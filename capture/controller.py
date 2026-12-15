import copy
from ipaddress import ip_address
import logging
import os
import threading
import time
import uuid
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

import psutil
from scapy.all import conf

from analysis.storage import _json_safe
from capture.pcap import prune_pcap_files
from main import DEFAULT_PACKET_QUEUE_CAPACITY, run_capture


LOGGER = logging.getLogger("nyx.capture")
ACTIVE_STATES = {"STARTING", "RUNNING", "STOPPING", "PROCESSING"}
PROJECT_ROOT = Path(__file__).resolve().parents[1]


class CaptureAlreadyRunning(RuntimeError):
    pass


def list_capture_interfaces():
    interfaces = []
    addresses_by_name = psutil.net_if_addrs()

    for interface in conf.ifaces.values():
        if not interface.is_valid():
            continue

        capture_name = getattr(interface, "network_name", None)
        name = getattr(interface, "name", None)
        if not capture_name or not name:
            continue

        flags = str(getattr(interface, "flags", ""))
        flag_set = set(flags.split("+"))
        is_up = "UP" in flag_set
        disconnected = "DISCONNECTED" in flag_set
        addresses = [
            address.address.split("%")[0]
            for address in addresses_by_name.get(name, [])
            if address.address
        ]
        has_ip_address = any(
            _is_ip_address(address) for address in addresses
        )

        interfaces.append({
            "id": str(capture_name),
            "name": str(name),
            "description": str(getattr(interface, "description", name)),
            "status": (
                "Disconnected" if disconnected else
                "Up" if is_up and has_ip_address else
                "No IP address" if is_up else
                "Down"
            ),
            "available": bool(is_up and not disconnected and has_ip_address),
            "addresses": addresses,
        })

    return sorted(interfaces, key=lambda item: (item["name"].casefold(), item["id"]))


def _is_ip_address(address):
    try:
        ip_address(address)
    except ValueError:
        return False
    return True


class CaptureController:
    """Own one background capture while keeping controls independent of HTTP."""

    def __init__(
        self,
        *,
        capture_runner=run_capture,
        interface_provider=list_capture_interfaces,
        model_path=None,
        database_path=None,
        export_dir=None,
        capture_queue_capacity=None,
        project_root=PROJECT_ROOT,
    ):
        if capture_queue_capacity is None:
            configured_capacity = os.environ.get("NYX_CAPTURE_QUEUE_CAPACITY")
            capture_queue_capacity = (
                int(configured_capacity)
                if configured_capacity is not None
                else DEFAULT_PACKET_QUEUE_CAPACITY
            )
        if (
            not isinstance(capture_queue_capacity, int)
            or isinstance(capture_queue_capacity, bool)
            or capture_queue_capacity < 1
        ):
            raise ValueError(
                "capture_queue_capacity must be a positive integer."
            )

        self._capture_runner = capture_runner
        self._interface_provider = interface_provider
        self._capture_queue_capacity = capture_queue_capacity
        self._project_root = Path(project_root)
        self._model_path = Path(model_path or (
            self._project_root / "nyx_traffic_model_15features.pkl"
        ))
        self._database_path = Path(database_path or self._project_root / "nyx.db")
        self._export_dir = Path(export_dir or self._project_root / "exports")
        self._lock = threading.RLock()
        self._state = "IDLE"
        self._session_id = None
        self._pcap_path = None
        self._interface = None
        self._duration_seconds = 0
        self._started_at = None
        self._started_monotonic = None
        self._ended_monotonic = None
        self._error = None
        self._results = None
        self._latest_update = None
        self._live_device_profiles = {}
        self._update_version = 0
        self._stop_event = None
        self._thread = None
        self._event_callback = None

    @property
    def project_root(self):
        return self._project_root

    @property
    def export_dir(self):
        return self._export_dir

    @property
    def database_path(self):
        return self._database_path

    def set_event_callback(self, callback):
        with self._lock:
            self._event_callback = callback

    def _notify_event(self, event):
        with self._lock:
            callback = self._event_callback
        if callback is None:
            return
        try:
            callback(event)
        except Exception:
            LOGGER.exception("Capture event callback failed")

    def list_interfaces(self):
        return self._interface_provider()

    def start(self, interface_id, duration_seconds=0):
        with self._lock:
            if self._state in ACTIVE_STATES:
                raise CaptureAlreadyRunning(
                    "A capture session is already starting, running, or stopping."
                )
            if self._thread is not None and self._thread.is_alive():
                raise CaptureAlreadyRunning(
                    "The previous capture session is still shutting down."
                )

        interfaces = self.list_interfaces()
        interface = next(
            (item for item in interfaces if item["id"] == interface_id), None
        )
        if interface is None:
            raise ValueError("The selected interface is not available from Scapy.")
        if not interface["available"]:
            raise ValueError(
                f"Interface '{interface['name']}' is {interface['status'].lower()}."
            )
        if not isinstance(duration_seconds, int) or duration_seconds < 0:
            raise ValueError("duration_seconds must be a non-negative integer.")

        with self._lock:
            if self._state in ACTIVE_STATES:
                raise CaptureAlreadyRunning(
                    "A capture session is already starting, running, or stopping."
                )
            if self._thread is not None and self._thread.is_alive():
                raise CaptureAlreadyRunning(
                    "The previous capture session is still shutting down."
                )

            self._session_id = str(uuid.uuid4())
            self._pcap_path = (
                self._export_dir / "captures" / "live" / f"{self._session_id}.pcap"
            )
            self._pcap_path.parent.mkdir(parents=True, exist_ok=True)
            prune_pcap_files(self._pcap_path.parent, keep=4)
            self._interface = interface
            self._duration_seconds = duration_seconds
            self._started_at = None
            self._started_monotonic = None
            self._ended_monotonic = None
            self._error = None
            self._results = None
            self._latest_update = None
            self._live_device_profiles = {}
            self._stop_event = threading.Event()
            self._state = "STARTING"
            self._update_version += 1
            args = SimpleNamespace(
                interface=interface["id"],
                duration=duration_seconds,
                timeout=60,
                model=str(self._project_root / "models" / "traffic_classifier.joblib"),
                iscx_model=str(self._model_path),
                database=str(self._database_path),
                export_dir=str(self._export_dir),
                pcap_path=str(self._pcap_path),
                capture_queue_capacity=self._capture_queue_capacity,
            )
            self._thread = threading.Thread(
                target=self._run_capture,
                args=(args, self._stop_event),
                name=f"nyx-capture-{self._session_id[:8]}",
                daemon=False,
            )
            self._notify_event({"type": "capture_status", "state": "STARTING"})
            self._thread.start()
            return self.get_status()

    def stop(self):
        with self._lock:
            if self._state == "STOPPING":
                return self.get_status()
            if self._state not in ("STARTING", "RUNNING"):
                raise ValueError("There is no active capture to stop.")

            self._state = "STOPPING"
            self._update_version += 1
            stop_event = self._stop_event
            status = self.get_status()

        stop_event.set()
        self._notify_event({"type": "capture_status", "state": "STOPPING"})
        return status

    def _mark_running(self):
        with self._lock:
            if self._started_monotonic is None:
                self._started_at = datetime.now().astimezone().isoformat()
                self._started_monotonic = time.monotonic()
            if self._state == "STARTING":
                self._state = "RUNNING"
                self._update_version += 1
                running = True
            else:
                running = False
        if running:
            self._notify_event({"type": "capture_status", "state": "RUNNING"})

    def _mark_processing(self):
        with self._lock:
            if self._state not in ACTIVE_STATES:
                return
            if self._started_monotonic is None:
                self._started_at = datetime.now().astimezone().isoformat()
                self._started_monotonic = time.monotonic()
            self._ended_monotonic = time.monotonic()
            self._state = "PROCESSING"
            self._update_version += 1
        self._notify_event({"type": "capture_status", "state": "PROCESSING"})

    def _publish_update(self, update):
        with self._lock:
            device_updates = (
                update.get("device_intelligence", {}).get("devices", [])
                if isinstance(update.get("device_intelligence"), dict)
                else []
            )
            for profile in device_updates:
                device_id = profile.get("device_id")
                if device_id:
                    self._live_device_profiles[device_id] = copy.deepcopy(profile)
            self._latest_update = _json_safe(update)
            self._update_version += 1
        self._notify_event({"type": "capture_update", "update": update})

    def _run_capture(self, args, stop_event):
        try:
            results = self._capture_runner(
                args,
                stop_event=stop_event,
                update_callback=self._publish_update,
                started_callback=self._mark_running,
                capture_finished_callback=self._mark_processing,
            )
        except Exception as exc:
            LOGGER.exception("Capture session failed")
            with self._lock:
                self._error = {"type": type(exc).__name__, "message": str(exc)}
                self._state = "ERROR"
                self._ended_monotonic = time.monotonic()
                self._update_version += 1
            self._notify_event({"type": "capture_status", "state": "ERROR"})
            return

        with self._lock:
            results = copy.deepcopy(results)
            pcap_path = self._pcap_path
            pcap_available = bool(
                pcap_path and pcap_path.is_file() and pcap_path.stat().st_size >= 24
            )
            pcap_size = pcap_path.stat().st_size if pcap_available else 0
            summary = results.setdefault("summary", {})
            summary["capture_session_id"] = self._session_id
            summary["source_type"] = "live"
            summary["pcap_export"] = {
                "available": pcap_available,
                "packet_count": summary.get("pcap_export", {}).get(
                    "packet_count", 0
                ),
                "file_size_bytes": pcap_size,
                "error": summary.get("pcap_export", {}).get("error"),
                "partial": summary.get("pcap_export", {}).get("partial", False),
            }
            results["capture_session"] = {
                "id": self._session_id,
                "source_type": "live",
                "interface": copy.deepcopy(self._interface),
                "started_at": self._started_at,
                "ended_at": datetime.now().astimezone().isoformat(),
            }
            self._results = _json_safe(results)
            self._live_device_profiles = {
                profile["device_id"]: copy.deepcopy(profile)
                for profile in results.get("device_profiles", [])
                if profile.get("device_id")
            }
            capture_error = results.get("capture_error")
            self._error = capture_error
            self._state = "ERROR" if capture_error else "COMPLETED"
            self._ended_monotonic = time.monotonic()
            self._update_version += 1
        self._notify_event({
            "type": "capture_status",
            "state": self._state,
        })

    def get_status(self):
        with self._lock:
            elapsed = 0.0
            if self._started_monotonic is not None:
                end = self._ended_monotonic or time.monotonic()
                elapsed = max(0.0, end - self._started_monotonic)
            summary = (
                self._latest_update.get("summary", {})
                if self._latest_update else {}
            )
            return {
                "state": self._state,
                "session_id": self._session_id,
                "interface": copy.deepcopy(self._interface),
                "duration_seconds": self._duration_seconds,
                "started_at": self._started_at,
                "elapsed_seconds": elapsed,
                "packet_count": summary.get("total_packets", 0),
                "has_results": self._results is not None,
                "pcap_export": (
                    copy.deepcopy(self._results.get("summary", {}).get("pcap_export"))
                    if self._results else {
                        "available": bool(
                            self._pcap_path
                            and self._pcap_path.is_file()
                            and self._pcap_path.stat().st_size >= 24
                        ),
                        "file_size_bytes": (
                            self._pcap_path.stat().st_size
                            if self._pcap_path and self._pcap_path.is_file()
                            else 0
                        ),
                    }
                ),
                "error": copy.deepcopy(self._error),
                "update_version": self._update_version,
                "latest_update": copy.deepcopy(self._latest_update),
            }

    def get_results(self):
        with self._lock:
            return copy.deepcopy(self._results)

    def get_live_device_profiles(self):
        with self._lock:
            return copy.deepcopy(list(self._live_device_profiles.values()))

    def get_pcap_path(self, session_id=None):
        with self._lock:
            if session_id is not None and session_id != self._session_id:
                return None
            return self._pcap_path

    def shutdown(self, timeout=15):
        with self._lock:
            active = self._state in ACTIVE_STATES
            thread = self._thread
        if active:
            try:
                self.stop()
            except ValueError:
                pass
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)
            if thread.is_alive():
                LOGGER.error(
                    "Capture thread did not stop within %.1f seconds", timeout
                )
