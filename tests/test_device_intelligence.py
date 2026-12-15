import ipaddress
import sqlite3
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from analysis.device_intelligence import (
    DeviceIntelligenceService,
    DeviceIntelligenceTracker,
)
from analysis.network_context import get_local_networks
from analysis.storage import NyxStorage
from api import create_app
from capture.controller import CaptureController
from fastapi.testclient import TestClient


class FakeDeviceOledBridge:
    def set_companion_status(self, _status):
        pass

    def set_event_handler(self, _handler):
        pass

    def start(self):
        pass

    def stop(self):
        pass


class DeviceIntelligenceTrackerTests(unittest.TestCase):
    def setUp(self):
        self.tracker = DeviceIntelligenceTracker(
            capture_id=1,
            local_networks=[ipaddress.ip_network("192.168.10.0/24")],
        )

    def test_discovers_local_mac_identity_and_keeps_remote_endpoint_as_destination(self):
        self.tracker.observe_packet(
            {
                "timestamp": "2026-12-01T10:00:01",
                "protocol": "TCP",
                "src_ip": "192.168.10.12",
                "dst_ip": "203.0.113.8",
                "src_mac": "02:00:00:00:00:12",
                "dst_mac": "02:00:00:00:00:01",
                "src_port": 41000,
                "dst_port": 443,
                "size": 100,
                "tcp_flags": "S",
            },
            service={"service": "HTTPS"},
        )

        [device] = self.tracker.get_profiles()
        self.assertEqual(device["device_id"], "mac:02:00:00:00:00:12")
        self.assertEqual(device["identification_status"], "partially_identified")
        self.assertEqual(device["ip_addresses"], ["192.168.10.12"])
        self.assertEqual(device["mac_addresses"], ["02:00:00:00:00:12"])
        self.assertEqual(device["packet_count"], 1)
        self.assertEqual(device["bytes_sent"], 100)
        self.assertEqual(device["bytes_received"], 0)
        self.assertEqual(device["destinations"][0]["ip"], "203.0.113.8")
        self.assertEqual(device["service_distribution"], {"HTTPS": 1})

    def test_upload_download_timestamps_and_multiple_destinations_are_accounted(self):
        packets = [
            {
                "timestamp": "2026-12-01T10:00:01",
                "protocol": "UDP",
                "src_ip": "192.168.10.12",
                "dst_ip": "8.8.8.8",
                "src_mac": "02:00:00:00:00:12",
                "src_port": 41000,
                "dst_port": 53,
                "size": 100,
            },
            {
                "timestamp": "2026-12-01T10:00:02",
                "protocol": "UDP",
                "src_ip": "1.1.1.1",
                "dst_ip": "192.168.10.12",
                "dst_mac": "02:00:00:00:00:12",
                "src_port": 53,
                "dst_port": 41000,
                "size": 60,
            },
            {
                "timestamp": "2026-12-01T10:01:03",
                "protocol": "TCP",
                "src_ip": "192.168.10.12",
                "dst_ip": "198.51.100.9",
                "src_mac": "02:00:00:00:00:12",
                "src_port": 42000,
                "dst_port": 443,
                "size": 80,
            },
        ]
        for packet in packets:
            self.tracker.observe_packet(packet)

        [device] = self.tracker.get_profiles()
        self.assertEqual(device["packet_count"], 3)
        self.assertEqual(device["bytes_sent"], 180)
        self.assertEqual(device["bytes_received"], 60)
        self.assertEqual(device["total_bytes"], 240)
        self.assertEqual(device["destination_count"], 3)
        self.assertEqual(device["first_seen"], "2026-12-01T10:00:01")
        self.assertEqual(device["last_seen"], "2026-12-01T10:01:03")
        self.assertEqual(len(device["activity"]), 2)

    def test_ip_only_identity_is_scoped_to_capture_and_missing_addresses_are_ignored(self):
        packet = {
            "timestamp": "2026-12-01T10:00:01",
            "protocol": "UDP",
            "src_ip": "192.168.10.12",
            "dst_ip": "8.8.8.8",
            "src_port": 41000,
            "dst_port": 53,
            "size": 64,
        }
        self.tracker.observe_packet(packet)
        [device] = self.tracker.get_profiles()
        self.assertEqual(device["device_id"], "ip:192.168.10.12@capture:1")

        another_capture = DeviceIntelligenceTracker(
            capture_id=2,
            local_networks=[ipaddress.ip_network("192.168.10.0/24")],
        )
        another_capture.observe_packet(packet)
        self.assertNotEqual(
            another_capture.get_profiles()[0]["device_id"],
            device["device_id"],
        )

        another_capture.observe_packet({
            "timestamp": "2026-12-01T10:00:02",
            "protocol": "ARP",
            "size": 42,
        })
        self.assertEqual(len(another_capture.get_profiles()), 1)

    def test_missing_timestamp_is_not_replaced_with_synthetic_history(self):
        self.tracker.observe_packet({
            "protocol": "UDP",
            "src_ip": "192.168.10.12",
            "dst_ip": "8.8.8.8",
            "src_mac": "02:00:00:00:00:12",
            "src_port": 41000,
            "dst_port": 53,
            "size": 64,
        })

        [device] = self.tracker.get_profiles()
        self.assertIsNone(device["first_seen"])
        self.assertIsNone(device["last_seen"])
        self.assertEqual(device["activity"], [])

    def test_arp_probe_does_not_create_a_fake_device_for_the_requested_ip(self):
        self.tracker.observe_packet({
            "timestamp": "2026-12-01T10:00:01",
            "protocol": "ARP",
            "arp_operation": 1,
            "src_ip": "192.168.10.12",
            "dst_ip": "192.168.10.44",
            "src_mac": "02:00:00:00:00:12",
            "dst_mac": "ff:ff:ff:ff:ff:ff",
            "size": 42,
        })

        [device] = self.tracker.get_profiles()
        self.assertEqual(device["ip_addresses"], ["192.168.10.12"])

    def test_mac_only_observation_is_kept_without_inventing_an_ip_address(self):
        self.tracker.observe_packet({
            "timestamp": "2026-12-01T10:00:01",
            "protocol": "UNKNOWN",
            "src_mac": "02:00:00:00:00:12",
            "size": 42,
        })

        [device] = self.tracker.get_profiles()
        self.assertEqual(device["device_id"], "mac:02:00:00:00:00:12")
        self.assertEqual(device["ip_addresses"], [])
        self.assertEqual(device["mac_addresses"], ["02:00:00:00:00:12"])

    def test_observed_predictions_and_alerts_are_attached_to_the_device(self):
        packet = {
            "timestamp": "2026-12-01T10:00:01",
            "protocol": "TCP",
            "src_ip": "192.168.10.12",
            "dst_ip": "203.0.113.8",
            "src_mac": "02:00:00:00:00:12",
            "src_port": 41000,
            "dst_port": 443,
            "size": 80,
        }
        alert = {
            "type": "UNUSUAL_BURST",
            "severity": "LOW",
            "description": "A traffic burst was observed.",
            "timestamp": packet["timestamp"],
            "evidence": {"packets": 4},
        }
        self.tracker.observe_packet(packet, alerts=[alert])
        self.tracker.record_prediction(packet, 3, {
            "predicted_communication_type": "BROWSING",
            "confidence": 0.72,
            "insufficient_evidence": False,
        })

        [device] = self.tracker.get_profiles()
        self.assertEqual(device["prediction_events"][0]["flow_id"], 3)
        self.assertEqual(
            device["prediction_events"][0]["predicted_communication_type"],
            "BROWSING",
        )
        self.assertEqual(device["alerts"], [alert])

    def test_alerts_remain_visible_when_historical_baseline_is_insufficient(self):
        packet = {
            "timestamp": "2026-12-01T10:00:01",
            "protocol": "TCP",
            "src_ip": "192.168.10.12",
            "dst_ip": "203.0.113.8",
            "src_mac": "02:00:00:00:00:12",
            "size": 80,
        }
        alert = {
            "type": "UNUSUAL_BURST",
            "severity": "LOW",
            "description": "A traffic burst was observed.",
            "timestamp": packet["timestamp"],
        }
        self.tracker.observe_packet(packet, alerts=[alert])
        service = DeviceIntelligenceService(":memory:")
        device = self.tracker.get_profiles()[0]

        insights = service._insights(device, [], service._baseline([]))
        self.assertEqual(insights[0]["status"], "insufficient_history")
        self.assertEqual(insights[1]["status"], "observed_alert")

    def test_changed_device_profiles_are_available_as_live_deltas(self):
        tracker = DeviceIntelligenceTracker(
            capture_id=1,
            local_networks=[ipaddress.ip_network("192.168.10.0/24")],
        )
        packet = {
            "timestamp": "2026-12-01T10:00:01",
            "protocol": "UDP",
            "src_ip": "192.168.10.12",
            "dst_ip": "8.8.8.8",
            "src_mac": "02:00:00:00:00:12",
            "size": 64,
        }
        tracker.observe_packet(packet)
        first_delta = tracker.get_changed_profiles()
        self.assertEqual(len(first_delta), 1)
        self.assertEqual(first_delta[0]["packet_count"], 1)
        self.assertEqual(tracker.get_changed_profiles(), [])

        packet["timestamp"] = "2026-12-01T10:00:02"
        tracker.observe_packet(packet)
        second_delta = tracker.get_changed_profiles()
        self.assertEqual(second_delta[0]["packet_count"], 2)


class NetworkContextTests(unittest.TestCase):
    def test_discovers_interface_networks_from_address_and_netmask(self):
        interface_address = SimpleNamespace(
            family=socket.AF_INET,
            address="192.168.10.12",
            netmask="255.255.255.0",
        )
        with patch(
            "analysis.network_context.psutil.net_if_addrs",
            return_value={"Ethernet": [interface_address]},
        ):
            self.assertEqual(
                get_local_networks(),
                {ipaddress.ip_network("192.168.10.0/24")},
            )


class DeviceIntelligencePersistenceTests(unittest.TestCase):
    def test_profiles_persist_and_baseline_requires_three_prior_sessions(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "nyx.db"
            storage = NyxStorage(database)
            for packets in (10, 12, 11, 100):
                capture_id = storage.start_capture("2026-12-01T10:00:00")
                profile = {
                    "device_id": "mac:02:00:00:00:00:12",
                    "identifier": "MAC observed · 02:00:00:00:00:12",
                    "identification_status": "partially_identified",
                    "ip_addresses": ["192.168.10.12"],
                    "mac_addresses": ["02:00:00:00:00:12"],
                    "first_seen": "2026-12-01T10:00:00",
                    "last_seen": "2026-12-01T10:00:30",
                    "packet_count": packets,
                    "total_bytes": packets * 100,
                    "bytes_sent": packets * 60,
                    "bytes_received": packets * 40,
                    "destination_count": 1,
                    "observed_flow_count": 1,
                    "active_flow_count": 1,
                    "completed_flow_count": 0,
                    "destinations": [{
                        "ip": "203.0.113.8",
                        "hostname": None,
                        "packet_count": packets,
                        "bytes": packets * 100,
                    }],
                    "protocol_distribution": {"TCP": packets},
                    "service_distribution": {"HTTPS": packets},
                    "communication_type_distribution": {"BROWSING": packets},
                    "prediction_events": [],
                    "alerts": [],
                    "activity": [],
                }
                storage.save_device_profiles(capture_id, [profile])
            storage.close()

            service = DeviceIntelligenceService(database)
            inventory = service.get_inventory()
            [device] = inventory["devices"]
            self.assertEqual(device["packet_count"], 133)
            self.assertEqual(device["baseline"]["sample_count"], 3)
            self.assertEqual(device["activity_status"], "unusual_activity")
            self.assertTrue(any("traffic" in item["what_changed"].lower()
                                for item in device["insights"]))

    def test_initializing_existing_database_adds_device_profile_storage(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "existing.db"
            connection = sqlite3.connect(database)
            connection.execute(
                """CREATE TABLE captures (
                capture_id INTEGER PRIMARY KEY AUTOINCREMENT,
                start_time TEXT NOT NULL
                )"""
            )
            connection.close()

            migrated = NyxStorage(database)
            tables = {
                row["name"] for row in migrated.connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
            self.assertIn("device_profiles", tables)
            migrated.close()

    def test_empty_database_returns_an_empty_inventory(self):
        with tempfile.TemporaryDirectory() as directory:
            service = DeviceIntelligenceService(Path(directory) / "empty.db")
            self.assertEqual(service.get_inventory()["devices"], [])

    def test_device_inventory_and_detail_api_endpoints(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            database = root / "nyx.db"
            storage = NyxStorage(database)
            capture_id = storage.start_capture("2026-12-01T10:00:00")
            storage.save_device_profiles(capture_id, [{
                "device_id": "mac:02:00:00:00:00:12",
                "identifier": "MAC observed · 02:00:00:00:00:12",
                "identification_status": "partially_identified",
                "ip_addresses": ["192.168.10.12"],
                "mac_addresses": ["02:00:00:00:00:12"],
                "first_seen": "2026-12-01T10:00:00",
                "last_seen": "2026-12-01T10:00:30",
                "packet_count": 4,
                "total_bytes": 400,
                "bytes_sent": 300,
                "bytes_received": 100,
                "destination_count": 1,
                "observed_flow_count": 1,
                "active_flow_count": 0,
                "completed_flow_count": 1,
                "destinations": [{
                    "ip": "203.0.113.8",
                    "hostname": None,
                    "packet_count": 4,
                    "bytes": 400,
                    "ports": [443],
                    "protocols": {"TCP": 4},
                    "services": {"HTTPS": 4},
                }],
                "protocol_distribution": {"TCP": 4},
                "service_distribution": {"HTTPS": 4},
                "communication_type_distribution": {},
                "prediction_events": [],
                "alerts": [],
                "activity": [{
                    "bucket_start": "2026-12-01T10:00:00",
                    "first_seen": "2026-12-01T10:00:00",
                    "last_seen": "2026-12-01T10:00:30",
                    "packet_count": 4,
                    "total_bytes": 400,
                    "bytes_sent": 300,
                    "bytes_received": 100,
                    "destinations": ["203.0.113.8"],
                    "protocol_distribution": {"TCP": 4},
                    "service_distribution": {"HTTPS": 4},
                    "alerts": [],
                    "prediction_events": [],
                }],
            }])
            storage.close()

            controller = CaptureController(
                database_path=database,
                export_dir=root / "exports",
                project_root=root,
                interface_provider=lambda: [],
            )
            app = create_app(
                controller=controller,
                oled_bridge=FakeDeviceOledBridge(),
            )
            device_id = "mac:02:00:00:00:00:12"
            with TestClient(app) as client:
                inventory = client.get("/api/devices")
                detail = client.get(f"/api/devices/{device_id}")
                activity = client.get(f"/api/devices/{device_id}/activity")
                destinations = client.get(
                    f"/api/devices/{device_id}/destinations"
                )
                statistics = client.get(
                    f"/api/devices/{device_id}/statistics"
                )
                alerts = client.get(f"/api/devices/{device_id}/alerts")
                insights = client.get(f"/api/devices/{device_id}/insights")
                missing = client.get("/api/devices/unknown")

            self.assertEqual(inventory.status_code, 200)
            self.assertEqual(
                inventory.json()["devices"][0]["device_id"],
                device_id,
            )
            self.assertEqual(detail.json()["bytes_sent"], 300)
            self.assertEqual(len(activity.json()["activity"]), 1)
            self.assertEqual(
                destinations.json()["destinations"][0]["ip"],
                "203.0.113.8",
            )
            self.assertEqual(statistics.json()["bytes_sent"], 300)
            self.assertEqual(alerts.json()["alerts"], [])
            self.assertEqual(insights.status_code, 200)
            self.assertEqual(missing.status_code, 404)

    def test_capture_controller_accumulates_incremental_device_updates(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            controller = CaptureController(
                database_path=root / "nyx.db",
                export_dir=root / "exports",
                project_root=root,
                interface_provider=lambda: [],
            )
            controller._publish_update({
                "device_intelligence": {
                    "devices": [{
                        "device_id": "mac:02:00:00:00:00:12",
                        "packet_count": 1,
                    }],
                },
            })
            controller._publish_update({
                "device_intelligence": {
                    "devices": [{
                        "device_id": "mac:02:00:00:00:00:12",
                        "packet_count": 2,
                    }],
                },
            })
            self.assertEqual(
                controller.get_live_device_profiles(),
                [{
                    "device_id": "mac:02:00:00:00:00:12",
                    "packet_count": 2,
                }],
            )

    def test_device_inventory_api_includes_live_capture_profiles(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            tracker = DeviceIntelligenceTracker(
                capture_id=1,
                local_networks=[ipaddress.ip_network("192.168.10.0/24")],
            )
            tracker.observe_packet({
                "timestamp": "2026-12-01T10:00:01",
                "protocol": "UDP",
                "src_ip": "192.168.10.12",
                "dst_ip": "8.8.8.8",
                "src_mac": "02:00:00:00:00:12",
                "size": 64,
            })
            controller = CaptureController(
                database_path=root / "nyx.db",
                export_dir=root / "exports",
                project_root=root,
                interface_provider=lambda: [],
            )
            controller._state = "RUNNING"
            controller._stop_event = threading.Event()
            controller._publish_update({
                "device_intelligence": {
                    "devices": tracker.get_changed_profiles(),
                },
            })
            app = create_app(
                controller=controller,
                oled_bridge=FakeDeviceOledBridge(),
            )
            with TestClient(app) as client:
                response = client.get("/api/devices")

            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json()["summary"]["currently_active_devices"], 1)
            self.assertEqual(response.json()["devices"][0]["packet_count"], 1)


if __name__ == "__main__":
    unittest.main()
