import threading
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fastapi.testclient import TestClient
from scapy.all import Ether, IP, PcapReader, PcapWriter, Raw, TCP

from api import build_companion_status, create_app
from capture.controller import CaptureController, list_capture_interfaces
from oled import OledSerialBridge


AVAILABLE_INTERFACE = {
    "id": r"\Device\NPF_{test}",
    "name": "Test Ethernet",
    "description": "Test interface",
    "status": "Up",
    "available": True,
    "addresses": ["192.0.2.10"],
}
DISCONNECTED_INTERFACE = {
    **AVAILABLE_INTERFACE,
    "id": r"\Device\NPF_{disconnected}",
    "name": "Disconnected",
    "status": "Disconnected",
    "available": False,
}


class BlockingCaptureRunner:
    def __init__(self):
        self.started = threading.Event()
        self.results = {
            "summary": {
                "total_packets": 1,
                "total_bytes": 64,
                "active_flows": 0,
                "completed_flows": 1,
                "packet_accounting": {
                    "packets_captured": 1,
                    "packets_parsed": 1,
                    "packets_added_to_tracked_flows": 1,
                    "successful_predictions": 1,
                },
                "final_prediction_accounting": {
                    "successful_predictions": 1,
                },
            },
            "flows": [{"flow_id": 1, "packet_count": 1}],
            "final_flow_predictions": [
                {"flow_id": 1, "prediction_status": "success"}
            ],
            "prediction_outcomes": [{"outcome": "predicted"}],
            "intelligence": [{"flow_id": 1}],
            "alerts": [],
            "capture_error": None,
        }

    def __call__(
        self, _args, *, stop_event, update_callback, started_callback,
        capture_finished_callback,
    ):
        started_callback()
        update_callback({
            "packet": {"packet_number": 1, "protocol": "UDP", "size": 64},
            "flow": {"flow_id": 1, "packet_count": 1},
            "prediction_event": {
                "flow_id": 1,
                "predicted_communication_type": "BROWSING",
                "confidence": 0.6,
                "insufficient_evidence": False,
            },
            "alerts": [],
            "latest_outcome": {"outcome": "predicted"},
            "summary": {
                "total_packets": 1,
                "total_bytes": 64,
                "packet_accounting": {
                    "packets_captured": 1,
                    "packets_parsed": 1,
                    "packets_added_to_tracked_flows": 1,
                    "successful_predictions": 1,
                },
            },
        })
        self.started.set()
        stop_event.wait(5)
        capture_finished_callback()
        return self.results


class FakeOledBridge:
    def __init__(self):
        self.expression = "SLEEPY"
        self.connected = False
        self.event_handler = None
        self.started = False
        self.stopped = False
        self.buttons = []
        self.interfaces = []
        self.selected_interface_id = None
        self.companion_status = {
            "state": "IDLE",
            "packets": 0,
            "active_flows": 0,
            "completed_flows": 0,
            "alerts": 0,
            "summary": "WAITING",
        }

    def set_event_handler(self, handler):
        self.event_handler = handler

    def start(self):
        self.started = True

    def stop(self):
        self.stopped = True

    def set_expression(self, expression):
        self.expression = expression
        return self.get_status()

    def set_companion_status(self, status):
        self.companion_status = dict(status)
        self.expression = status["expression"]
        return self.get_status()

    def send_button(self, button):
        if self.connected:
            self.buttons.append(button)
            return True
        return False

    def set_interface_options(self, interfaces, selected_interface_id=None):
        self.interfaces = list(interfaces)
        self.selected_interface_id = selected_interface_id
        return {
            "interface_count": len(self.interfaces),
            "selected_interface_id": self.selected_interface_id,
        }

    def get_status(self):
        return {
            "connected": self.connected,
            "port": "COM12",
            "baud_rate": 115200,
            "expression": self.expression,
            "last_error": None,
            "last_connected_at": None,
            "companion_status": dict(self.companion_status),
            "display_state": (
                self.companion_status["state"] if self.connected else "DISCONNECTED"
            ),
        }


def build_controller(runner=None, interfaces=None):
    interface_rows = interfaces or [AVAILABLE_INTERFACE, DISCONNECTED_INTERFACE]
    return CaptureController(
        capture_runner=runner or BlockingCaptureRunner(),
        interface_provider=lambda: interface_rows,
        project_root=".",
        model_path="test-model.pkl",
        database_path="test-nyx.db",
        export_dir="test-exports",
    )


def wait_for_state(controller, expected, timeout=2):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status = controller.get_status()
        if status["state"] == expected:
            return status
        time.sleep(0.01)
    raise AssertionError(f"Capture did not reach {expected}: {controller.get_status()}")


class CaptureApiTests(unittest.TestCase):
    def write_test_pcap(self, path, packets):
        writer = PcapWriter(str(path), append=False, sync=True)
        try:
            for packet in packets:
                writer.write(packet)
        finally:
            writer.close()

    def test_controller_passes_configured_queue_capacity_to_capture_runner(self):
        observed_capacities = []

        def runner(args, *, stop_event, update_callback, started_callback,
                   capture_finished_callback):
            observed_capacities.append(args.capture_queue_capacity)
            started_callback()
            capture_finished_callback()
            return {
                "summary": {},
                "flows": [],
                "final_flow_predictions": [],
                "prediction_outcomes": [],
                "intelligence": [],
                "alerts": [],
                "capture_error": None,
            }

        with tempfile.TemporaryDirectory() as directory:
            controller = CaptureController(
                capture_runner=runner,
                interface_provider=lambda: [AVAILABLE_INTERFACE],
                project_root=directory,
                capture_queue_capacity=17,
            )
            self.addCleanup(controller.shutdown)
            controller.start(AVAILABLE_INTERFACE["id"])
            wait_for_state(controller, "COMPLETED")

        self.assertEqual(observed_capacities, [17])

    def test_interface_listing_marks_up_wan_miniports_unavailable(self):
        wifi = SimpleNamespace(
            is_valid=lambda: True,
            network_name=r"\Device\NPF_{wifi}",
            name="Wi-Fi",
            description="Wireless adapter",
            flags="UP",
        )
        wan_miniport = SimpleNamespace(
            is_valid=lambda: True,
            network_name=r"\Device\NPF_{wan}",
            name="Local Area Connection* 10",
            description="WAN Miniport (Network Monitor)",
            flags="UP",
        )
        addresses = {
            "Wi-Fi": [
                SimpleNamespace(address="10-68-38-BB-AE-9E"),
                SimpleNamespace(address="192.168.1.20"),
            ],
            "Local Area Connection* 10": [],
        }

        with (
            patch("capture.controller.conf.ifaces", {"wifi": wifi, "wan": wan_miniport}),
            patch("capture.controller.psutil.net_if_addrs", return_value=addresses),
        ):
            interfaces = list_capture_interfaces()

        wifi_result = next(item for item in interfaces if item["name"] == "Wi-Fi")
        wan_result = next(
            item for item in interfaces if item["name"] == "Local Area Connection* 10"
        )
        self.assertTrue(wifi_result["available"])
        self.assertEqual(wifi_result["status"], "Up")
        self.assertFalse(wan_result["available"])
        self.assertEqual(wan_result["status"], "No IP address")

    def test_health_interface_listing_and_empty_results(self):
        controller = build_controller()
        with TestClient(create_app(controller, FakeOledBridge())) as client:
            self.assertEqual(client.get("/api/health").json(), {"status": "ok"})
            interfaces = client.get("/api/interfaces").json()["interfaces"]
            self.assertEqual([item["name"] for item in interfaces], [
                "Test Ethernet", "Disconnected",
            ])
            self.assertEqual(client.get("/api/capture/status").json()["state"], "IDLE")
            self.assertEqual(client.get("/api/capture/results").status_code, 404)

    def test_invalid_interface_duplicate_start_stop_and_completed_results(self):
        runner = BlockingCaptureRunner()
        controller = build_controller(runner)
        with TestClient(create_app(controller, FakeOledBridge())) as client:
            self.assertEqual(
                client.post(
                    "/api/capture/start",
                    json={"interface_id": "not-an-interface"},
                ).status_code,
                422,
            )
            self.assertEqual(
                client.post(
                    "/api/capture/start",
                    json={"interface_id": DISCONNECTED_INTERFACE["id"]},
                ).status_code,
                422,
            )

            started = client.post(
                "/api/capture/start",
                json={
                    "interface_id": AVAILABLE_INTERFACE["id"],
                    "duration_seconds": 30,
                },
            )
            self.assertEqual(started.status_code, 200)
            self.assertIn(started.json()["state"], ("STARTING", "RUNNING"))
            self.assertTrue(runner.started.wait(1))

            duplicate = client.post(
                "/api/capture/start",
                json={"interface_id": AVAILABLE_INTERFACE["id"]},
            )
            self.assertEqual(duplicate.status_code, 409)
            duplicate_with_invalid_interface = client.post(
                "/api/capture/start",
                json={"interface_id": "unavailable"},
            )
            self.assertEqual(duplicate_with_invalid_interface.status_code, 409)

            stopped = client.post("/api/capture/stop")
            self.assertEqual(stopped.status_code, 200)
            self.assertEqual(stopped.json()["state"], "STOPPING")
            completed = wait_for_state(controller, "COMPLETED")
            self.assertTrue(completed["has_results"])
            self.assertEqual(client.get("/api/oled/status").json()["expression"], "HAPPY")
            companion = client.get("/api/oled/status").json()["companion_status"]
            self.assertEqual(companion["packets"], 1)
            self.assertEqual(companion["completed_flows"], 1)
            self.assertEqual(companion["alerts"], 0)

            results_response = client.get("/api/capture/results")
            self.assertEqual(results_response.status_code, 200)
            results = results_response.json()
            self.assertEqual(results["summary"]["packet_accounting"]["packets_captured"], 1)
            self.assertEqual(
                results["summary"]["final_prediction_accounting"][
                    "successful_predictions"
                ],
                1,
            )
            self.assertEqual(results["final_flow_predictions"][0]["prediction_status"], "success")

    def test_processing_state_freezes_capture_elapsed_while_results_finalize(self):
        processing_ready = threading.Event()
        allow_finalize = threading.Event()
        seen_duration = []

        def runner(
            args, *, stop_event, update_callback, started_callback,
            capture_finished_callback,
        ):
            seen_duration.append(args.duration)
            started_callback()
            capture_finished_callback()
            processing_ready.set()
            allow_finalize.wait(1)
            return {"summary": {}, "flows": [], "final_flow_predictions": [],
                    "prediction_outcomes": [], "intelligence": [], "alerts": []}

        with tempfile.TemporaryDirectory() as directory:
            controller = CaptureController(
                capture_runner=runner,
                interface_provider=lambda: [AVAILABLE_INTERFACE],
                project_root=directory,
                export_dir=Path(directory) / "exports",
            )
            controller.start(AVAILABLE_INTERFACE["id"], 2)
            self.assertTrue(processing_ready.wait(1))
            processing_status = controller.get_status()
            time.sleep(0.02)
            self.assertEqual(controller.get_status()["state"], "PROCESSING")
            self.assertEqual(
                controller.get_status()["elapsed_seconds"],
                processing_status["elapsed_seconds"],
            )
            self.assertEqual(seen_duration, [2])
            allow_finalize.set()
            self.assertEqual(wait_for_state(controller, "COMPLETED")["state"], "COMPLETED")

    def test_websocket_streams_status_and_capture_updates(self):
        runner = BlockingCaptureRunner()
        controller = build_controller(runner)
        with TestClient(create_app(controller, FakeOledBridge())) as client:
            with client.websocket_connect("/api/ws/capture") as websocket:
                initial = websocket.receive_json()
                self.assertEqual(initial["type"], "capture_update")
                self.assertEqual(initial["status"]["state"], "IDLE")

                response = client.post(
                    "/api/capture/start",
                    json={"interface_id": AVAILABLE_INTERFACE["id"]},
                )
                self.assertEqual(response.status_code, 200)
                self.assertTrue(runner.started.wait(1))

                update = websocket.receive_json()
                for _ in range(3):
                    if update["status"]["latest_update"] is not None:
                        break
                    update = websocket.receive_json()
                self.assertEqual(update["type"], "capture_update")
                self.assertEqual(
                    update["status"]["latest_update"]["prediction_event"][
                        "predicted_communication_type"
                    ],
                    "BROWSING",
                )
                self.assertEqual(update["status"]["packet_count"], 1)
                client.post("/api/capture/stop")
                wait_for_state(controller, "COMPLETED")

    def test_capture_error_is_reported_and_controller_recovers(self):
        def failing_runner(
            _args, *, stop_event, update_callback, started_callback,
            capture_finished_callback,
        ):
            started_callback()
            raise PermissionError("Npcap access denied")

        controller = build_controller(failing_runner)
        with TestClient(create_app(controller, FakeOledBridge())) as client:
            response = client.post(
                "/api/capture/start",
                json={"interface_id": AVAILABLE_INTERFACE["id"]},
            )
            self.assertEqual(response.status_code, 200)
            status = wait_for_state(controller, "ERROR")
            self.assertEqual(status["error"]["type"], "PermissionError")
            self.assertEqual(status["error"]["message"], "Npcap access denied")
            self.assertIsNone(controller.get_results())
            self.assertEqual(client.get("/api/oled/status").json()["expression"], "SLEEPY")

    def test_oled_routes_queue_expression_and_forward_navigation_buttons(self):
        bridge = FakeOledBridge()
        with TestClient(create_app(build_controller(), bridge)) as client:
            with client.websocket_connect("/api/ws/oled") as websocket:
                status = websocket.receive_json()
                self.assertEqual(status["type"], "oled_status")
                self.assertEqual(status["status"]["port"], "COM12")
                self.assertEqual(status["status"]["expression"], "SLEEPY")
                self.assertEqual(
                    status["status"]["companion_status"]["state"], "IDLE"
                )
                self.assertEqual(
                    client.get("/api/oled/status").json()["display_state"],
                    "DISCONNECTED",
                )

                response = client.post(
                    "/api/oled/expression",
                    json={"expression": "CURIOUS"},
                )
                self.assertEqual(response.status_code, 200)
                self.assertTrue(response.json()["queued"])
                self.assertEqual(bridge.expression, "CURIOUS")
                expression = client.post(
                    "/api/oled/expression",
                    json={"expression": "LOVE"},
                )
                self.assertEqual(expression.status_code, 200)
                self.assertEqual(bridge.expression, "LOVE")
                self.assertEqual(
                    client.post(
                        "/api/oled/expression",
                        json={"expression": "NOT_SUPPORTED"},
                    ).status_code,
                    422,
                )

                interface_options = client.post(
                    "/api/oled/interfaces",
                    json={
                        "interfaces": [
                            {"id": "ethernet-id", "name": "Ethernet"},
                            {"id": "wifi-id", "name": "Wi-Fi"},
                        ],
                        "selected_interface_id": "wifi-id",
                    },
                )
                self.assertEqual(interface_options.status_code, 200)
                self.assertEqual(interface_options.json(), {
                    "interface_count": 2,
                    "selected_interface_id": "wifi-id",
                })
                self.assertEqual(bridge.selected_interface_id, "wifi-id")

                bridge.connected = True
                button = client.post("/api/oled/button", json={"button": "SELECT"})
                self.assertEqual(button.status_code, 200)
                self.assertTrue(button.json()["device_forwarded"])
                self.assertEqual(bridge.buttons, ["SELECT"])
                self.assertEqual(websocket.receive_json(), {
                    "type": "button",
                    "button": "SELECT",
                    "source": "keyboard",
                })
                bridge.event_handler({
                    "type": "menu_action",
                    "action": "ALERTS",
                    "source": "oled",
                })
                self.assertEqual(websocket.receive_json(), {
                    "type": "menu_action",
                    "action": "ALERTS",
                    "source": "oled",
                })
                bridge.event_handler({
                    "type": "interface_selected",
                    "index": 1,
                    "interface_id": "wifi-id",
                    "name": "Wi-Fi",
                    "source": "oled",
                })
                self.assertEqual(websocket.receive_json(), {
                    "type": "interface_selected",
                    "index": 1,
                    "interface_id": "wifi-id",
                    "name": "Wi-Fi",
                    "source": "oled",
                })

    def test_capture_lifecycle_and_live_activity_drive_oled_expressions(self):
        controller = build_controller()
        bridge = FakeOledBridge()
        with TestClient(create_app(controller, bridge)):
            controller._notify_event({
                "type": "capture_status",
                "state": "STARTING",
            })
            self.assertEqual(bridge.expression, "WAKE")

            controller._notify_event({
                "type": "capture_status",
                "state": "RUNNING",
            })
            self.assertEqual(bridge.expression, "WAKE")
            time.sleep(0.61)

            controller._notify_event({
                "type": "capture_update",
                "update": {
                    "packet": {"packet_number": 1},
                    "flow": {"flow_id": 1},
                    "device_intelligence": {
                        "devices": [{"device_id": "device-1"}],
                    },
                    "prediction_event": {
                        "predicted_communication_type": "BROWSING",
                        "identified_service": {"service": "HTTPS"},
                    },
                },
            })
            self.assertEqual(bridge.expression, "CURIOUS")

            controller._notify_event({
                "type": "capture_update",
                "update": {
                    "packet": {"packet_number": 2},
                    "flow": {"flow_id": 1},
                },
            })
            self.assertEqual(bridge.expression, "CURIOUS")
            time.sleep(1.01)
            controller._notify_event({
                "type": "capture_update",
                "update": {"packet": {"packet_number": 3}, "flow": {"flow_id": 1}},
            })
            self.assertEqual(bridge.expression, "FOCUSED")

            controller._notify_event({
                "type": "capture_update",
                "update": {
                    "alerts": [{
                        "type": "PERIODIC_COMMUNICATION",
                        "severity": "MEDIUM",
                    }],
                },
            })
            self.assertEqual(bridge.expression, "ALERT")
            controller._notify_event({
                "type": "capture_status",
                "state": "PROCESSING",
            })
            self.assertEqual(bridge.expression, "FOCUSED")
            self.assertEqual(bridge.companion_status["summary"], "FINAL ANALYSIS")
            controller._notify_event({
                "type": "capture_status",
                "state": "COMPLETED",
                "update": {
                    "summary": {
                        "total_packets": 3,
                        "active_flows": 1,
                        "completed_flows": 2,
                    },
                },
            })
            self.assertEqual(bridge.expression, "ALERT")
            self.assertEqual(bridge.companion_status["packets"], 3)
            self.assertEqual(bridge.companion_status["active_flows"], 1)
            self.assertEqual(bridge.companion_status["completed_flows"], 2)
            self.assertEqual(bridge.companion_status["alerts"], 1)

    def test_companion_status_mapping_covers_lifecycle_and_final_results(self):
        summary = {
            "total_packets": 128,
            "active_flows": 3,
            "completed_flows": 5,
        }
        cases = [
            ("IDLE", {}, "IDLE", "SLEEPY"),
            ("STARTING", {}, "ANALYSING", "WAKE"),
            ("RUNNING", {}, "ANALYSING", "IDLE"),
            ("PROCESSING", {}, "ANALYSING", "FOCUSED"),
            (
                "RUNNING",
                {"expression": "CURIOUS", "summary_message": "NEW FLOW"},
                "ANALYSING",
                "CURIOUS",
            ),
            (
                "COMPLETED",
                {
                    "alerts": [{"severity": "HIGH", "type": "PERIODIC_COMMUNICATION"}],
                    "prediction_event": {"insufficient_evidence": True},
                },
                "ALERT",
                "ALERT",
            ),
            ("COMPLETED", {}, "CLEAR", "HAPPY"),
            ("DISCONNECTED", {}, "DISCONNECTED", "SLEEPY"),
        ]
        for capture_state, extra, expected_state, expected_expression in cases:
            with self.subTest(state=expected_state):
                result = build_companion_status(
                    capture_state,
                    summary,
                    extra.get("alerts", []),
                    extra.get("prediction_event"),
                    expression=extra.get("expression"),
                    summary_message=extra.get("summary_message"),
                )
                self.assertEqual(result["state"], expected_state)
                self.assertEqual(result["expression"], expected_expression)
                self.assertEqual(result["packets"], 128)
                self.assertEqual(result["active_flows"], 3)
                self.assertEqual(result["completed_flows"], 5)

    def test_completed_companion_status_uses_final_capture_summary(self):
        class CompletedCaptureController:
            project_root = "."
            export_dir = "."
            event_callback = None

            def set_event_callback(self, callback):
                self.event_callback = callback

            def get_status(self):
                return {
                    "state": "COMPLETED",
                    "session_id": "completed-session",
                    "latest_update": {
                        "summary": {
                            "total_packets": 128,
                            "active_flows": 3,
                            "completed_flows": 1,
                        },
                    },
                }

            def get_results(self):
                return {
                    "summary": {
                        "total_packets": 128,
                        "active_flows": 0,
                        "completed_flows": 4,
                    },
                    "alerts": [],
                    "final_flow_predictions": [],
                }

            def shutdown(self):
                return None

        controller = CompletedCaptureController()
        with TestClient(create_app(controller, FakeOledBridge())) as client:
            controller.event_callback({
                "type": "capture_status",
                "state": "COMPLETED",
            })
            status = client.get("/api/oled/status").json()["companion_status"]

        self.assertEqual(status["active_flows"], 0)
        self.assertEqual(status["completed_flows"], 4)

    def test_unfamiliar_port_and_low_confidence_do_not_trigger_alert(self):
        result = build_companion_status(
            "COMPLETED",
            {"total_packets": 4},
            alerts=[{"type": "UNCOMMON_DESTINATION_PORT", "severity": "LOW"}],
            prediction_event={"classification_status": "low_confidence"},
        )

        self.assertEqual(result["state"], "CLEAR")
        self.assertEqual(result["alerts"], 0)
        self.assertEqual(result["expression"], "HAPPY")

    def test_failed_or_unavailable_prediction_still_completes_normally(self):
        for prediction_status in ("error", "unavailable"):
            with self.subTest(prediction_status=prediction_status):
                result = build_companion_status(
                    "COMPLETED",
                    final_predictions=[{
                        "prediction_status": prediction_status,
                    }],
                )
                self.assertEqual(result["state"], "CLEAR")
                self.assertEqual(result["expression"], "HAPPY")

    def test_serial_connection_failure_does_not_interrupt_packet_capture(self):
        controller = build_controller()
        bridge = OledSerialBridge(
            serial_factory=lambda *_args, **_kwargs: (_ for _ in ()).throw(
                OSError("COM12 is unavailable")
            ),
            reconnect_seconds=0.01,
        )
        with TestClient(create_app(controller, bridge)) as client:
            started = client.post(
                "/api/capture/start",
                json={"interface_id": AVAILABLE_INTERFACE["id"]},
            )
            self.assertEqual(started.status_code, 200)
            self.assertTrue(controller._capture_runner.started.wait(1))
            self.assertEqual(client.get("/api/health").status_code, 200)
            client.post("/api/capture/stop")
            self.assertEqual(wait_for_state(controller, "COMPLETED")["state"], "COMPLETED")

    def test_capture_pcap_download_preserves_original_timestamp_and_packet_layers(self):
        packet = (
            Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb")
            / IP(src="192.0.2.1", dst="198.51.100.2")
            / TCP(sport=43210, dport=443, flags="S")
        )
        packet.time = 1700000000.123456

        def runner(
            args, *, stop_event, update_callback, started_callback,
            capture_finished_callback,
        ):
            self.write_test_pcap(args.pcap_path, [packet])
            started_callback()
            return {
                "summary": {
                    "packet_accounting": {"packets_captured": 1},
                    "total_packets": 1,
                    "total_bytes": len(bytes(packet)),
                },
                "flows": [],
                "final_flow_predictions": [],
                "prediction_outcomes": [{
                    "capture_packet_index": 1,
                    "packet_number": 1,
                    "flow_id": None,
                    "outcome": "skipped",
                    "reason": "unsupported_protocol",
                }],
                "intelligence": [],
                "alerts": [],
                "capture_error": None,
            }

        with tempfile.TemporaryDirectory() as directory:
            controller = CaptureController(
                capture_runner=runner,
                interface_provider=lambda: [AVAILABLE_INTERFACE],
                project_root=directory,
                export_dir=Path(directory) / "exports",
            )
            with TestClient(create_app(controller, FakeOledBridge())) as client:
                start = client.post(
                    "/api/capture/start",
                    json={"interface_id": AVAILABLE_INTERFACE["id"]},
                )
                self.assertEqual(start.status_code, 200)
                completed = wait_for_state(controller, "COMPLETED")
                capture_id = completed["session_id"]

                download = client.get(f"/api/captures/{capture_id}/pcap")
                self.assertEqual(download.status_code, 200)
                self.assertIn("NYX_capture_", download.headers["content-disposition"])
                downloaded = Path(directory) / "downloaded.pcap"
                downloaded.write_bytes(download.content)
                with PcapReader(str(downloaded)) as reader:
                    original = next(iter(reader))
                self.assertAlmostEqual(float(original.time), 1700000000.123456, places=5)

                details = client.get(
                    f"/api/captures/{capture_id}/packets/1"
                ).json()
                self.assertEqual(details["capture_packet_index"], 1)
                self.assertEqual(details["protocol_layers"][-1]["name"], "TCP")
                self.assertEqual(details["protocol_layers"][-1]["fields"]["flags"], "S")
                self.assertEqual(details["outcome"]["reason"], "unsupported_protocol")

    def test_offline_pcap_import_is_isolated_and_available_for_inspection(self):
        packets = []
        for offset, flags in ((0.0, "S"), (0.25, "A")):
            packet = (
                Ether()
                / IP(src="192.0.2.10", dst="198.51.100.20")
                / TCP(sport=42000, dport=443, flags=flags)
            )
            packet.time = 1700000000 + offset
            packets.append(packet)

        with tempfile.TemporaryDirectory() as directory:
            pcap_path = Path(directory) / "source.pcap"
            self.write_test_pcap(pcap_path, packets)
            controller = CaptureController(
                interface_provider=lambda: [AVAILABLE_INTERFACE],
                project_root=Path(__file__).resolve().parents[1],
                export_dir=Path(directory) / "exports",
            )
            with TestClient(create_app(controller, FakeOledBridge())) as client:
                response = client.post(
                    "/api/offline/import",
                    files={
                        "file": (
                            "analyst-sample.pcap",
                            pcap_path.read_bytes(),
                            "application/vnd.tcpdump.pcap",
                        )
                    },
                )
                self.assertEqual(response.status_code, 200, response.text)
                results = response.json()
                capture_id = results["capture_session"]["id"]
                self.assertEqual(results["capture_session"]["source_type"], "offline")
                self.assertEqual(results["capture_session"]["input_filename"], "analyst-sample.pcap")
                self.assertEqual(results["summary"]["total_packets"], 2)
                self.assertEqual(
                    results["summary"]["packet_accounting"]["packet_processing_errors"],
                    0,
                )
                self.assertEqual(
                    results["summary"]["packet_accounting"]["prediction_errors"],
                    0,
                )
                self.assertEqual(len(results["prediction_outcomes"]), 2)
                self.assertTrue(all(
                    outcome["outcome"] != "pending"
                    for outcome in results["prediction_outcomes"]
                ))
                self.assertEqual(controller.get_status()["state"], "IDLE")
                self.assertEqual(
                    client.get(f"/api/captures/{capture_id}/pcap").content,
                    pcap_path.read_bytes(),
                )
                packet_details = client.get(
                    f"/api/captures/{capture_id}/packets/2"
                ).json()
                self.assertEqual(packet_details["protocol"], "TCP")
                self.assertEqual(packet_details["relative_timestamp_seconds"], 0.25)
                self.assertEqual(
                    client.get("/api/captures/history").json()["captures"][0]["id"],
                    capture_id,
                )

    def test_offline_import_rejects_bad_extension_and_non_pcap_data(self):
        controller = build_controller()
        with TestClient(create_app(controller, FakeOledBridge())) as client:
            wrong_extension = client.post(
                "/api/offline/import",
                files={"file": ("sample.pcapng", b"not a capture")},
            )
            self.assertEqual(wrong_extension.status_code, 422)

            wrong_magic = client.post(
                "/api/offline/import",
                files={"file": ("sample.pcap", b"not a capture")},
            )
            self.assertEqual(wrong_magic.status_code, 422)

    def test_offline_import_json_sanitizes_infinite_values_for_browser(self):
        packet = (
            Ether()
            / IP(src="192.0.2.10", dst="198.51.100.20")
            / TCP(sport=42000, dport=443, flags="S")
        )

        with tempfile.TemporaryDirectory() as directory:
            pcap_path = Path(directory) / "source.pcap"
            self.write_test_pcap(pcap_path, [packet])
            controller = CaptureController(
                interface_provider=lambda: [AVAILABLE_INTERFACE],
                project_root=Path(__file__).resolve().parents[1],
                export_dir=Path(directory) / "exports",
            )
            fake_results = {
                "summary": {"total_packets": 1},
                "flows": [{"directional_byte_ratio": float("inf")}],
                "final_flow_predictions": [],
                "prediction_outcomes": [],
                "intelligence": [],
                "alerts": [],
            }
            with TestClient(create_app(controller, FakeOledBridge())) as client:
                with patch("capture.offline.run_capture", return_value=fake_results):
                    response = client.post(
                        "/api/offline/import",
                        headers={"Origin": "http://127.0.0.1:5173"},
                        files={
                            "file": (
                                "one-way.pcap",
                                pcap_path.read_bytes(),
                                "application/vnd.tcpdump.pcap",
                            )
                        },
                    )

            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(
                response.headers.get("access-control-allow-origin"),
                "http://127.0.0.1:5173",
            )
            self.assertIsNone(
                response.json()["flows"][0]["directional_byte_ratio"]
            )


if __name__ == "__main__":
    unittest.main()
