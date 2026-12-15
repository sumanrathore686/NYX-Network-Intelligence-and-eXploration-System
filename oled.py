import logging
import os
import queue
import re
import threading
import time
from datetime import datetime, timezone

import serial


LOGGER = logging.getLogger("nyx.oled")
COMPANION_STATES = {
    "CLEAR",
    "ANALYSING",
    "UNCERTAIN",
    "ALERT",
    "IDLE",
    "DISCONNECTED",
}
EXPRESSIONS = {
    "IDLE",
    "CURIOUS",
    "FOCUSED",
    "SLEEPY",
    "WAKE",
    "ALERT",
    "HAPPY",
    "CONFUSED",
    "EXCITED",
    "LOVE",
    "SAD",
}
BUTTONS = {"UP", "DOWN", "SELECT", "BACK"}
MENU_ACTIONS = {
    "LIVE_MONITOR",
    "SELECT_INTERFACE",
    "NETWORK_STATUS",
    "ALERT_SUMMARY",
    "SYSTEM_INFO",
    "INSPECT_INTERFACE",
    "NETWORK_OVERVIEW",
    "ALERTS",
    "SETTINGS",
}
MAX_MESSAGE_LENGTH = 95
STATUS_HEARTBEAT_SECONDS = 1.0
MAX_COUNT = 4_294_967_295
MAX_INTERFACE_OPTIONS = 16
MAX_INTERFACE_LABEL_LENGTH = 20


def expression_for_state(state):
    return {
        "CLEAR": "HAPPY",
        "ANALYSING": "FOCUSED",
        "UNCERTAIN": "CURIOUS",
        "ALERT": "ALERT",
        "IDLE": "IDLE",
        "DISCONNECTED": "SLEEPY",
    }.get(state, "SLEEPY")


def normalize_companion_status(status):
    if not isinstance(status, dict):
        raise ValueError("OLED companion status must be an object.")
    state = status.get("state")
    if state not in COMPANION_STATES:
        raise ValueError(f"Unsupported OLED companion state: {state!r}")

    counts = {}
    for field in ("packets", "active_flows", "completed_flows", "alerts"):
        value = status.get(field, 0)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError(f"OLED companion {field} must be a non-negative integer.")
        counts[field] = min(value, MAX_COUNT)

    summary = status.get("summary", "")
    if not isinstance(summary, str):
        raise ValueError("OLED companion summary must be text.")
    summary = re.sub(r"\s+", " ", re.sub(r"[^A-Z0-9 _-]", "", summary.upper()))
    summary = summary[:18].strip()
    expression = status.get("expression", expression_for_state(state))
    if expression not in EXPRESSIONS:
        raise ValueError(f"Unsupported OLED companion expression: {expression!r}")
    return {
        "state": state,
        **counts,
        "summary": summary,
        "expression": expression,
    }


def format_companion_status(status):
    normalized = normalize_companion_status(status)
    message = (
        "STAT:{state}|{packets}|{active_flows}|{completed_flows}|{alerts}|{summary}\n"
    ).format(**normalized)
    if len(message.encode("ascii")) > MAX_MESSAGE_LENGTH:
        raise ValueError("OLED companion status exceeds the serial line limit.")
    return message


def normalize_interface_options(options, selected_interface_id=None):
    if not isinstance(options, list):
        raise ValueError("OLED interface options must be a list.")
    if len(options) > MAX_INTERFACE_OPTIONS:
        raise ValueError(
            f"OLED supports at most {MAX_INTERFACE_OPTIONS} interface options."
        )

    normalized = []
    seen_ids = set()
    for option in options:
        if not isinstance(option, dict):
            raise ValueError("Each OLED interface option must be an object.")
        interface_id = option.get("id")
        name = option.get("name")
        if (
            not isinstance(interface_id, str)
            or not interface_id.strip()
            or len(interface_id) > 256
        ):
            raise ValueError("OLED interface IDs must be non-empty text up to 256 characters.")
        if interface_id in seen_ids:
            raise ValueError("OLED interface IDs must be unique.")
        if not isinstance(name, str) or not name.strip():
            raise ValueError("OLED interface names must be non-empty text.")

        label = re.sub(r"\s+", " ", name.upper())
        label = re.sub(r"[^A-Z0-9 ._-]", "", label).strip()
        label = label[:MAX_INTERFACE_LABEL_LENGTH].strip()
        if not label:
            raise ValueError("OLED interface names must contain displayable characters.")

        seen_ids.add(interface_id)
        normalized.append({
            "id": interface_id,
            "name": name,
            "label": label,
        })

    if selected_interface_id in ("", None):
        selected_interface_id = None
    elif not isinstance(selected_interface_id, str):
        raise ValueError("The selected OLED interface ID must be text.")
    elif selected_interface_id not in seen_ids:
        raise ValueError("The selected OLED interface must be in the available options.")

    return tuple(normalized), selected_interface_id


def parse_device_message(message):
    if isinstance(message, bytes):
        if len(message) > MAX_MESSAGE_LENGTH:
            return None
        try:
            message = message.decode("ascii")
        except UnicodeDecodeError:
            return None
    if not isinstance(message, str) or len(message) > MAX_MESSAGE_LENGTH:
        return None

    command = message.strip().upper()
    if command in {"NYX_READY", "DISPLAY WORKING"}:
        return {"type": "device_status", "status": command, "source": "oled"}
    button = parse_button_message(command)
    if button is not None:
        return {"type": "button", "button": button, "source": "oled"}
    if command.startswith("EVENT:"):
        action = command[6:]
        interface_match = re.fullmatch(r"INTERFACE_SELECTED:(\d{1,2})", action)
        if interface_match:
            index = int(interface_match.group(1))
            if index < MAX_INTERFACE_OPTIONS:
                return {
                    "type": "interface_selected",
                    "index": index,
                    "source": "oled",
                }
        if action in MENU_ACTIONS:
            return {"type": "menu_action", "action": action, "source": "oled"}
    return None


def parse_button_message(message):
    if isinstance(message, bytes):
        if len(message) > MAX_MESSAGE_LENGTH:
            return None
        try:
            message = message.decode("ascii")
        except UnicodeDecodeError:
            return None
    if not isinstance(message, str) or len(message) > MAX_MESSAGE_LENGTH:
        return None

    command = message.strip().upper()
    if command.startswith("BTN:"):
        command = command[4:]
    return command if command in BUTTONS else None


class OledSerialBridge:
    """Single-threaded owner of the OLED serial connection."""

    def __init__(
        self,
        port=None,
        baud_rate=115200,
        reconnect_seconds=2.0,
        serial_factory=None,
    ):
        self.port = port or os.getenv("NYX_SERIAL_PORT", "COM12")
        self.baud_rate = baud_rate
        self.reconnect_seconds = reconnect_seconds
        self._serial_factory = serial_factory or serial.Serial
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._thread = None
        self._event_handler = None
        self._expression = "IDLE"
        self._companion_status = normalize_companion_status({
            "state": "IDLE",
            "summary": "WAITING",
        })
        self._button_commands = queue.Queue(maxsize=32)
        self._interface_options = ()
        self._selected_interface_id = None
        self._interface_options_version = 0
        self._status = {
            "connected": False,
            "port": self.port,
            "baud_rate": self.baud_rate,
            "expression": self._expression,
            "last_error": None,
            "last_connected_at": None,
        }

    def set_event_handler(self, handler):
        with self._lock:
            self._event_handler = handler

    def start(self):
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._run,
                name="nyx-oled-serial",
                daemon=True,
            )
            self._thread.start()

    def stop(self, timeout=2.0):
        self._stop_event.set()
        with self._lock:
            thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)
            if thread.is_alive():
                LOGGER.error("OLED serial worker did not stop within %.1f seconds", timeout)

    def set_expression(self, expression):
        normalized = expression.upper() if isinstance(expression, str) else ""
        if normalized not in EXPRESSIONS:
            raise ValueError(f"Unsupported OLED expression: {expression!r}")
        with self._lock:
            self._expression = normalized
            self._status["expression"] = normalized
            return self._status_snapshot()

    def set_companion_status(self, status):
        normalized = normalize_companion_status(status)
        with self._lock:
            self._companion_status = normalized
            self._expression = normalized["expression"]
            self._status["expression"] = normalized["expression"]
            self._status["companion_status"] = dict(normalized)
            return self._status_snapshot()

    def set_interface_options(self, options, selected_interface_id=None):
        normalized, selected_id = normalize_interface_options(
            options,
            selected_interface_id,
        )
        with self._lock:
            if (
                normalized != self._interface_options
                or selected_id != self._selected_interface_id
            ):
                self._interface_options = normalized
                self._selected_interface_id = selected_id
                self._interface_options_version += 1
            return {
                "interface_count": len(self._interface_options),
                "selected_interface_id": self._selected_interface_id,
            }

    def send_button(self, button):
        normalized = button.upper() if isinstance(button, str) else ""
        if normalized not in BUTTONS:
            raise ValueError(f"Unsupported OLED button: {button!r}")
        with self._lock:
            if not self._status["connected"]:
                return False
        try:
            self._button_commands.put_nowait(normalized)
        except queue.Full:
            LOGGER.warning("Dropping OLED button command because the serial queue is full")
            return False
        return True

    def get_status(self):
        with self._lock:
            return self._status_snapshot()

    def _status_snapshot(self):
        status = dict(self._status)
        status["companion_status"] = dict(self._companion_status)
        status["display_state"] = (
            self._companion_status["state"]
            if self._status["connected"] else "DISCONNECTED"
        )
        return status

    def _emit(self, event):
        with self._lock:
            handler = self._event_handler
        if handler is None:
            return
        try:
            handler(event)
        except Exception:
            LOGGER.exception("OLED event handler failed")

    def _set_connection(self, connected, error=None):
        with self._lock:
            changed = self._status["connected"] != connected
            self._status["connected"] = connected
            self._status["last_error"] = error
            if connected:
                self._status["last_connected_at"] = datetime.now(
                    timezone.utc
                ).isoformat()
            status = self._status_snapshot()
        if changed or error:
            self._emit({"type": "oled_status", "status": status})

    def _run(self):
        while not self._stop_event.is_set():
            connection = None
            try:
                connection = self._serial_factory(
                    self.port,
                    self.baud_rate,
                    timeout=0.1,
                    write_timeout=1,
                )
                LOGGER.info("OLED serial bridge connected on %s", self.port)
                self._set_connection(True)
                sent_expression = None
                sent_companion_status = None
                sent_interface_options_version = None
                last_status_sent = 0.0

                while not self._stop_event.is_set():
                    with self._lock:
                        expression = self._expression
                        companion_status = dict(self._companion_status)
                        interface_options = self._interface_options
                        selected_interface_id = self._selected_interface_id
                        interface_options_version = self._interface_options_version
                    if expression != sent_expression:
                        connection.write(f"EXPR:{expression}\n".encode("ascii"))
                        sent_expression = expression

                    if interface_options_version != sent_interface_options_version:
                        connection.write(b"IFACE_CLEAR\n")
                        for index, option in enumerate(interface_options):
                            connection.write(
                                f"IFACE:{index}|{option['label']}\n".encode("ascii")
                            )
                        selected_index = next(
                            (
                                index for index, option in enumerate(interface_options)
                                if option["id"] == selected_interface_id
                            ),
                            None,
                        )
                        current_value = (
                            str(selected_index) if selected_index is not None else "NONE"
                        )
                        connection.write(
                            f"IFACE_CURRENT:{current_value}\n".encode("ascii")
                        )
                        sent_interface_options_version = interface_options_version

                    now = time.monotonic()
                    if (
                        companion_status != sent_companion_status
                        or now - last_status_sent >= STATUS_HEARTBEAT_SECONDS
                    ):
                        connection.write(
                            format_companion_status(companion_status).encode("ascii")
                        )
                        sent_companion_status = companion_status
                        last_status_sent = now

                    try:
                        button = self._button_commands.get_nowait()
                    except queue.Empty:
                        button = None
                    if button is not None:
                        connection.write(f"{button}\n".encode("ascii"))

                    message = connection.readline()
                    if not message:
                        continue
                    event = parse_device_message(message)
                    if event is None:
                        LOGGER.warning("Ignoring malformed OLED serial message: %r", message[:MAX_MESSAGE_LENGTH])
                        continue
                    if event["type"] == "interface_selected":
                        with self._lock:
                            if event["index"] >= len(self._interface_options):
                                option = None
                            else:
                                option = self._interface_options[event["index"]]
                                self._selected_interface_id = option["id"]
                        if option is None:
                            LOGGER.warning(
                                "OLED selected unavailable interface index %s",
                                event["index"],
                            )
                            continue
                        event.update({
                            "interface_id": option["id"],
                            "name": option["name"],
                        })
                    self._emit(event)

                connection.write(b"EXPR:SLEEPY\n")
                connection.flush()
            except Exception as exc:
                LOGGER.warning("OLED serial communication failed on %s: %s", self.port, exc)
                self._set_connection(False, str(exc))
                if not self._stop_event.is_set():
                    self._stop_event.wait(self.reconnect_seconds)
            finally:
                if connection is not None:
                    try:
                        connection.close()
                    except Exception:
                        LOGGER.exception("Failed to close OLED serial connection")
                self._set_connection(False, self.get_status()["last_error"])

        LOGGER.info("OLED serial bridge stopped")
