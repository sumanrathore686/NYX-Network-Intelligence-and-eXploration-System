import queue
import threading
import time
import unittest

from oled import (
    OledSerialBridge,
    format_companion_status,
    parse_button_message,
    parse_device_message,
)


class FakeSerial:
    def __init__(self, _port, _baud_rate, **_kwargs):
        self.messages = queue.Queue()
        self.writes = []
        self.closed = False

    def readline(self):
        try:
            return self.messages.get(timeout=0.01)
        except queue.Empty:
            return b""

    def write(self, message):
        self.writes.append(message)
        return len(message)

    def flush(self):
        return None

    def close(self):
        self.closed = True


class OledSerialBridgeTests(unittest.TestCase):
    def test_bridge_accepts_every_firmware_expression(self):
        bridge = OledSerialBridge()

        for expression in (
            "IDLE", "CURIOUS", "FOCUSED", "SLEEPY", "WAKE", "ALERT",
            "HAPPY", "CONFUSED", "EXCITED", "LOVE", "SAD",
        ):
            with self.subTest(expression=expression):
                self.assertEqual(
                    bridge.set_expression(expression)["expression"],
                    expression,
                )

    def test_button_protocol_accepts_legacy_and_prefixed_lines_safely(self):
        self.assertEqual(parse_button_message(b"UP\r\n"), "UP")
        self.assertEqual(parse_button_message("BTN:select"), "SELECT")
        self.assertIsNone(parse_button_message("EXPR:ALERT"))
        self.assertIsNone(parse_button_message(b"\xff"))
        self.assertIsNone(parse_button_message(b"A" * 97))
        self.assertEqual(
            parse_device_message(b"EVENT:NETWORK_OVERVIEW\n"),
            {
                "type": "menu_action",
                "action": "NETWORK_OVERVIEW",
                "source": "oled",
            },
        )
        for action in (
            "LIVE_MONITOR",
            "SELECT_INTERFACE",
            "NETWORK_STATUS",
            "ALERT_SUMMARY",
            "SYSTEM_INFO",
        ):
            with self.subTest(action=action):
                self.assertEqual(
                    parse_device_message(f"EVENT:{action}\n"),
                    {
                        "type": "menu_action",
                        "action": action,
                        "source": "oled",
                    },
                )
        self.assertEqual(
            parse_device_message(b"EVENT:INTERFACE_SELECTED:2\n"),
            {
                "type": "interface_selected",
                "index": 2,
                "source": "oled",
            },
        )
        self.assertIsNone(parse_device_message(b"EVENT:INTERFACE_SELECTED:16\n"))
        self.assertIsNone(parse_device_message(b"EVENT:INTERFACE_SELECTED:X\n"))
        self.assertIsNone(parse_device_message(b"EVENT:RUN_UNKNOWN_COMMAND\n"))

    def test_interface_options_are_bounded_and_selected_ids_must_exist(self):
        bridge = OledSerialBridge()

        result = bridge.set_interface_options(
            [
                {"id": "ethernet", "name": "Ethernet"},
                {"id": "wifi", "name": "Wi-Fi"},
            ],
            "wifi",
        )

        self.assertEqual(result, {
            "interface_count": 2,
            "selected_interface_id": "wifi",
        })
        with self.assertRaisesRegex(ValueError, "must be in the available options"):
            bridge.set_interface_options([{"id": "ethernet", "name": "Ethernet"}], "wifi")
        with self.assertRaisesRegex(ValueError, "at most"):
            bridge.set_interface_options([
                {"id": str(index), "name": f"Interface {index}"}
                for index in range(17)
            ])

    def test_companion_status_protocol_is_bounded_and_sanitized(self):
        message = format_companion_status({
            "state": "ALERT",
            "packets": 128,
            "active_flows": 3,
            "completed_flows": 5,
            "alerts": 2,
            "summary": "2 suspicious / DNS",
        })

        self.assertEqual(message, "STAT:ALERT|128|3|5|2|2 SUSPICIOUS DNS\n")
        self.assertLessEqual(len(message.encode("ascii")), 96)

    def test_serial_owner_sends_expressions_and_relays_buttons(self):
        fake_serial = FakeSerial("COM12", 115200)
        opened = threading.Event()
        received = []

        def serial_factory(port, baud_rate, **kwargs):
            self.assertEqual(port, "COM12")
            self.assertEqual(baud_rate, 115200)
            self.assertEqual(kwargs["timeout"], 0.1)
            opened.set()
            return fake_serial

        bridge = OledSerialBridge(
            serial_factory=serial_factory,
            reconnect_seconds=0.01,
        )
        bridge.set_interface_options(
            [
                {"id": "ethernet-id", "name": "Ethernet Adapter"},
                {"id": "wifi-id", "name": "Wi-Fi"},
            ],
            "wifi-id",
        )
        bridge.set_event_handler(received.append)
        bridge.start()
        self.assertTrue(opened.wait(1))

        deadline = time.monotonic() + 1
        while b"EXPR:IDLE\n" not in fake_serial.writes and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertIn(b"EXPR:IDLE\n", fake_serial.writes)
        self.assertIn(b"STAT:IDLE|0|0|0|0|WAITING\n", fake_serial.writes)
        self.assertIn(b"IFACE_CLEAR\n", fake_serial.writes)
        self.assertIn(b"IFACE:0|ETHERNET ADAPTER\n", fake_serial.writes)
        self.assertIn(b"IFACE:1|WI-FI\n", fake_serial.writes)
        self.assertIn(b"IFACE_CURRENT:1\n", fake_serial.writes)

        bridge.set_expression("FOCUSED")
        deadline = time.monotonic() + 1
        while b"EXPR:FOCUSED\n" not in fake_serial.writes and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertIn(b"EXPR:FOCUSED\n", fake_serial.writes)

        status = bridge.set_companion_status({
            "state": "ANALYSING",
            "packets": 128,
            "active_flows": 3,
            "completed_flows": 5,
            "alerts": 0,
            "summary": "CAPTURE ACTIVE",
        })
        self.assertEqual(status["expression"], "FOCUSED")
        deadline = time.monotonic() + 1
        while b"STAT:ANALYSING|128|3|5|0|CAPTURE ACTIVE\n" not in fake_serial.writes and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertIn(b"STAT:ANALYSING|128|3|5|0|CAPTURE ACTIVE\n", fake_serial.writes)

        bridge.set_companion_status({
            "state": "ANALYSING",
            "expression": "CURIOUS",
            "packets": 129,
            "active_flows": 3,
            "completed_flows": 5,
            "alerts": 0,
            "summary": "NEW FLOW",
        })
        deadline = time.monotonic() + 1
        while b"EXPR:CURIOUS\n" not in fake_serial.writes and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertIn(b"EXPR:CURIOUS\n", fake_serial.writes)
        self.assertTrue(bridge.send_button("SELECT"))
        deadline = time.monotonic() + 1
        while b"SELECT\n" not in fake_serial.writes and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertIn(b"SELECT\n", fake_serial.writes)

        fake_serial.messages.put(b"BTN:DOWN\n")
        fake_serial.messages.put(b"EVENT:ALERTS\n")
        fake_serial.messages.put(b"EVENT:INTERFACE_SELECTED:0\n")
        deadline = time.monotonic() + 1
        while (
            not any(event.get("button") == "DOWN" for event in received)
            or not any(event.get("action") == "ALERTS" for event in received)
            or not any(event.get("type") == "interface_selected" for event in received)
        ) and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(any(event.get("button") == "DOWN" for event in received))
        self.assertTrue(any(event.get("action") == "ALERTS" for event in received))
        selected_event = next(
            event for event in received if event.get("type") == "interface_selected"
        )
        self.assertEqual(selected_event["interface_id"], "ethernet-id")
        self.assertEqual(selected_event["name"], "Ethernet Adapter")
        bridge.stop()
        self.assertTrue(fake_serial.closed)

    def test_failed_connection_retries_and_recovers(self):
        attempts = []
        connected_serial = FakeSerial("COM12", 115200)
        connected = threading.Event()

        def serial_factory(*_args, **_kwargs):
            attempts.append(1)
            if len(attempts) == 1:
                raise OSError("port busy")
            connected.set()
            return connected_serial

        bridge = OledSerialBridge(
            serial_factory=serial_factory,
            reconnect_seconds=0.01,
        )
        bridge.set_companion_status({
            "state": "ALERT",
            "expression": "ALERT",
            "summary": "SECURITY ALERT",
        })
        bridge.start()
        self.assertTrue(connected.wait(1))
        deadline = time.monotonic() + 1
        while (
            (
                not bridge.get_status()["connected"]
                or b"EXPR:ALERT\n" not in connected_serial.writes
            )
            and time.monotonic() < deadline
        ):
            time.sleep(0.01)
        self.assertTrue(bridge.get_status()["connected"])
        self.assertIn(b"EXPR:ALERT\n", connected_serial.writes)
        self.assertGreaterEqual(len(attempts), 2)
        bridge.stop()


if __name__ == "__main__":
    unittest.main()
