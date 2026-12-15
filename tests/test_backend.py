import csv
import json
import sqlite3
import threading
import tempfile
import time
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from scapy.all import PcapReader
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether

from analysis.evidence_correlator import EvidenceCorrelator
from analysis.flow_feature_extractor import FlowFeatureExtractor
from analysis.flow_tracker import FlowTracker
from analysis.packet_parser import analyze_packet
from analysis.scenario_b_classifier import (
    SCENARIO_B_FEATURE_NAMES,
    ScenarioBTrafficClassifier,
)
from analysis.service_identifier import identify_service
from analysis.storage import NyxStorage, export_flow_features_csv, export_json
from analysis.traffic_classifier import TrafficClassifier
from analysis.traffic_characteristics import TrafficCharacteristics
from analysis.traffic_pattern_analyzer import TrafficPatternAnalyzer
from main import (
    build_final_flow_predictions,
    prediction_distribution,
    run_capture,
)


def packet_data(timestamp, src_ip="10.0.0.1", dst_ip="8.8.8.8",
                src_port=12345, dst_port=443, protocol="UDP",
                size=100, payload_length=20):
    return {
        "timestamp": timestamp.isoformat(),
        "protocol": protocol,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "size": size,
        "payload_length": payload_length,
        "tcp_flags": "",
    }


class PacketParserTests(unittest.TestCase):
    def test_ipv4_tcp_and_udp(self):
        tcp = analyze_packet(Ether()/IP(src="10.0.0.1", dst="8.8.8.8")/TCP(sport=1234, dport=443))
        udp = analyze_packet(IP(src="10.0.0.1", dst="8.8.8.8")/UDP(sport=1234, dport=53)/DNS(rd=1, qd=DNSQR(qname=b"example.com")))
        self.assertEqual(tcp["ip_version"], 4)
        self.assertEqual(tcp["protocol"], "TCP")
        self.assertEqual(udp["protocol"], "UDP")
        self.assertEqual(udp["dns_query"], "example.com")

    def test_ipv6_tcp_udp_and_arp(self):
        tcp = analyze_packet(IPv6(src="2001:db8::1", dst="2001:db8::2")/TCP(sport=1234, dport=443))
        udp = analyze_packet(IPv6(src="2001:db8::1", dst="2001:db8::2")/UDP(sport=1234, dport=53))
        arp = analyze_packet(ARP(op=1, psrc="10.0.0.1", pdst="10.0.0.2"))
        self.assertEqual(tcp["ip_version"], 6)
        self.assertEqual(udp["protocol"], "UDP")
        self.assertEqual(arp["protocol"], "ARP")

    def test_dns_response_and_malformed_packet(self):
        response = analyze_packet(IP(src="8.8.8.8", dst="10.0.0.1")/UDP(sport=53, dport=1234)/DNS(qr=1, an=DNSRR(rrname="example.com", rdata="93.184.216.34")))
        malformed = analyze_packet(b"not a scapy packet")
        self.assertIn("dns_answers", response)
        self.assertIn("packet_number", malformed)

    def test_http_and_unfamiliar_udp_payloads_are_not_mislabeled_as_quic(self):
        http_service = identify_service({
            "protocol": "TCP",
            "src_port": 43000,
            "dst_port": 80,
            "payload_bytes": b"GET /status HTTP/1.1\r\nHost: demo.test\r\n\r\n",
        })
        unfamiliar_udp_service = identify_service({
            "protocol": "UDP",
            "src_port": 43000,
            "dst_port": 53000,
            "payload_bytes": b"G" + bytes(32),
        })
        quic_header_service = identify_service({
            "protocol": "UDP",
            "src_port": 43000,
            "dst_port": 53000,
            "payload_bytes": b"\xc0" + bytes(32),
        })

        self.assertEqual(http_service["service"], "HTTP")
        self.assertEqual(unfamiliar_udp_service["service"], "UNKNOWN")
        self.assertEqual(quic_header_service["service"], "QUIC")
        self.assertEqual(quic_header_service["confidence"], "Signature-indicative")


class FlowTrackerTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime.now()

    def test_bidirectional_ipv4_flow_and_separation(self):
        tracker = FlowTracker(timeout=60)
        forward = packet_data(self.now)
        reverse = packet_data(self.now + timedelta(seconds=1),
                              src_ip="8.8.8.8", dst_ip="10.0.0.1",
                              src_port=443, dst_port=12345)
        tcp = packet_data(self.now, protocol="TCP", dst_port=80)
        first = tracker.update_flow(forward)
        self.assertEqual(tracker.update_flow(reverse)["flow_id"], first["flow_id"])
        self.assertEqual(tracker.update_flow(tcp)["flow_id"], 2)

    def test_rejects_missing_endpoints_unsupported_and_ipv6(self):
        tracker = FlowTracker()
        self.assertIsNone(tracker.update_flow({"protocol": "ICMP", "size": 10}))
        self.assertIsNone(tracker.update_flow(packet_data(self.now, protocol="UDP", dst_ip=None)))
        flow = tracker.update_flow(packet_data(self.now, src_ip="2001:db8::1", dst_ip="2001:db8::2"))
        self.assertIsNotNone(flow)

    def test_idle_expiration_preserves_completed_flow(self):
        tracker = FlowTracker(timeout=10)
        first = tracker.update_flow(packet_data(self.now))
        completed = tracker.remove_expired_flows(self.now + timedelta(seconds=11))
        self.assertEqual(completed, 1)
        self.assertEqual(len(tracker.completed_flows), 1)
        self.assertIn(first["flow_id"], tracker.completed_flows)


class FeatureTests(unittest.TestCase):
    def test_feature_statistics_and_sequences(self):
        tracker = FlowTracker()
        extractor = FlowFeatureExtractor()
        now = datetime.now()
        flow = None
        for i, size in enumerate((100, 150, 500)):
            data = packet_data(now + timedelta(seconds=i), size=size)
            flow = tracker.update_flow(data, "Outbound" if i != 1 else "Inbound")
            features = extractor.update(flow, data, "Outbound" if i != 1 else "Inbound")
        self.assertEqual(features["packet_count"], 3)
        self.assertEqual(features["total_bytes"], 750)
        self.assertEqual(features["max_packet_size"], 500)
        self.assertEqual(len(features["packet_size_sequence"]), 3)

    def test_single_packet_and_zero_duration_are_not_reliable(self):
        extractor = FlowFeatureExtractor()
        tracker = FlowTracker()
        now = datetime.now()
        data = packet_data(now)
        flow = tracker.update_flow(data)
        features = extractor.update(flow, data, "Outbound")
        self.assertFalse(features["reliable_rate"])
        self.assertEqual(features["duration_seconds"], 0)
        self.assertEqual(features["duration"], 0)
        self.assertIsNone(features["flowPktsPerSecond"])
        self.assertIsNone(features["min_flowiat"])

    def test_scenario_b_units_rates_and_sample_iat_deviation(self):
        tracker = FlowTracker()
        extractor = FlowFeatureExtractor()
        now = datetime.now()
        flow = None
        features = None
        for offset, payload_length in ((0, 10), (1, 20), (3, 30)):
            data = packet_data(
                now + timedelta(seconds=offset),
                size=100,
                payload_length=payload_length,
            )
            flow = tracker.update_flow(data)
            features = extractor.update(flow, data, "Outbound")

        self.assertEqual(features["duration"], 3_000_000)
        self.assertEqual(features["flowPktsPerSecond"], 1.0)
        self.assertEqual(features["flowBytesPerSecond"], 20.0)
        self.assertEqual(features["min_flowiat"], 1_000_000)
        self.assertEqual(features["max_flowiat"], 2_000_000)
        self.assertEqual(features["mean_flowiat"], 1_500_000)
        self.assertAlmostEqual(features["std_flowiat"], 707106.7811865476)

    def test_active_idle_threshold_matches_confirmed_five_seconds(self):
        tracker = FlowTracker()
        extractor = FlowFeatureExtractor(activity_timeout_microseconds=5_000_000)
        now = datetime.now()
        features = None
        for offset in (0, 1, 7, 8):
            data = packet_data(now + timedelta(seconds=offset))
            flow = tracker.update_flow(data)
            features = extractor.update(flow, data, "Outbound")

        self.assertEqual(features["mean_active"], 1_000_000)
        self.assertEqual(features["mean_idle"], 6_000_000)

    def test_bidirectional_flow_uses_one_flow_wide_clock(self):
        tracker = FlowTracker()
        extractor = FlowFeatureExtractor()
        now = datetime.now()
        forward = packet_data(now)
        flow = tracker.update_flow(forward)
        extractor.update(flow, forward, "Outbound")

        backward = packet_data(
            now + timedelta(seconds=1),
            src_ip="8.8.8.8",
            dst_ip="10.0.0.1",
            src_port=443,
            dst_port=12345,
        )
        reverse_flow = tracker.update_flow(backward)
        features = extractor.update(reverse_flow, backward, "Inbound")

        self.assertEqual(reverse_flow["flow_id"], flow["flow_id"])
        self.assertEqual(reverse_flow["src_ip"], "10.0.0.1")
        self.assertEqual(features["packet_count"], 2)
        self.assertEqual(features["min_flowiat"], 1_000_000)

    def test_missing_timestamp_marks_training_timing_features_missing(self):
        tracker = FlowTracker()
        extractor = FlowFeatureExtractor()
        now = datetime.now()
        first = packet_data(now)
        first.pop("timestamp")
        flow = tracker.update_flow(first)
        extractor.update(flow, first, "Outbound")

        second = packet_data(now + timedelta(seconds=1))
        flow = tracker.update_flow(second)
        features = extractor.update(flow, second, "Outbound")

        self.assertIsNone(features["duration"])
        self.assertIsNone(features["flowPktsPerSecond"])
        self.assertIsNone(features["min_flowiat"])

    def test_flow_timestamps_active_duration_and_reporting_fields(self):
        tracker = FlowTracker()
        extractor = FlowFeatureExtractor()
        now = datetime(2026, 11, 25, 12, 0, 0)
        features = None
        flow = None
        for offset, direction in ((0, "Outbound"), (2, "Inbound"),
                                  (10, "Outbound"), (12, "Inbound")):
            data = packet_data(now + timedelta(seconds=offset), size=100)
            flow = tracker.update_flow(data, direction)
            features = extractor.update(flow, data, direction)

        self.assertEqual(features["first_packet_timestamp"], now.isoformat())
        self.assertEqual(
            features["last_packet_timestamp"],
            (now + timedelta(seconds=12)).isoformat(),
        )
        self.assertEqual(features["duration_seconds"], 12)
        self.assertEqual(
            features["active_packet_observation_duration_seconds"], 4
        )
        self.assertEqual(features["packet_count"], 4)
        self.assertEqual(features["total_bytes"], 400)
        self.assertEqual(features["inbound_bytes"], 200)
        self.assertEqual(features["outbound_bytes"], 200)
        self.assertEqual(features["protocol"], "UDP")
        self.assertEqual(features["source_ip"], "10.0.0.1")
        self.assertEqual(features["destination_ip"], "8.8.8.8")


class PredictionReportingTests(unittest.TestCase):
    @staticmethod
    def flow(flow_id):
        return {
            "flow_id": flow_id,
            "status": "expired",
            "completed_at": datetime(2026, 11, 25, 12, 0, flow_id),
            "protocol": "UDP",
            "src_ip": "10.0.0." + str(flow_id),
            "src_port": 12000 + flow_id,
            "dst_ip": "8.8.8.8",
            "dst_port": 443,
            "endpoint_1": ("10.0.0." + str(flow_id), 12000 + flow_id),
            "endpoint_2": ("8.8.8.8", 443),
        }

    @staticmethod
    def features(flow_id, packet_count, total_bytes):
        return {
            "flow_id": flow_id,
            "packet_count": packet_count,
            "observation_count": packet_count,
            "feature_snapshot_complete": True,
            "total_bytes": total_bytes,
            "inbound_bytes": 0,
            "outbound_bytes": total_bytes,
            "duration_seconds": 1.0,
            "bidirectional_ratio": 0.0,
            "packets_per_second": float(packet_count),
            "reliable_rate": packet_count > 1,
        }

    @staticmethod
    def context():
        return {
            1: {
                "service": {
                    "service": "UNKNOWN",
                    "confidence": "Unidentified",
                    "detection_method": "No Match",
                },
                "direction": "Outbound",
                "alerts": [],
            },
            2: {
                "service": {
                    "service": "UNKNOWN",
                    "confidence": "Unidentified",
                    "detection_method": "No Match",
                },
                "direction": "Inbound",
                "alerts": [],
            },
        }

    @staticmethod
    def prediction(label, confidence, category="Moderate", insufficient=False):
        return {
            "communication_type": label,
            "confidence": confidence,
            "confidence_category": category,
            "insufficient_evidence": insufficient,
            "model_available": True,
            "limitations": ["Test classifier output."],
            "probabilities": {label: confidence},
        }

    def test_final_prediction_uses_matching_final_features_and_confidence(self):
        class SnapshotClassifier:
            def __init__(self):
                self.snapshots = []

            def predict(self, features):
                self.snapshots.append(dict(features))
                if features["packet_count"] == 3:
                    return PredictionReportingTests.prediction(
                        "File transfer", 0.83, "High"
                    )
                return PredictionReportingTests.prediction(
                    "Web browsing", 0.61
                )

        classifier = SnapshotClassifier()
        final_features = {1: self.features(1, 3, 300)}
        final = build_final_flow_predictions(
            [self.flow(1)],
            final_features,
            classifier,
            EvidenceCorrelator(),
            self.context(),
        )

        self.assertEqual(classifier.snapshots[0]["packet_count"], 3)
        self.assertEqual(classifier.snapshots[0]["total_bytes"], 300)
        self.assertEqual(final[0]["supporting_features"], final_features[1])
        self.assertEqual(
            final[0]["predicted_communication_type"], "File transfer"
        )
        self.assertEqual(final[0]["confidence"], 0.83)
        self.assertEqual(final[0]["confidence_category"], "High")
        self.assertEqual(final[0]["prediction_status"], "success")

    def test_final_prediction_failure_does_not_reuse_prior_label(self):
        class FailingClassifier:
            def predict(self, features):
                raise RuntimeError("final inference failed")

        final = build_final_flow_predictions(
            [self.flow(1)],
            {1: self.features(1, 3, 300)},
            FailingClassifier(),
            EvidenceCorrelator(),
            self.context(),
        )

        self.assertEqual(final[0]["prediction_status"], "error")
        self.assertIsNone(final[0]["predicted_communication_type"])
        self.assertIsNone(final[0]["confidence"])
        self.assertEqual(final[0]["prediction_error"]["type"], "RuntimeError")
        self.assertEqual(prediction_distribution(final), {})

    def test_final_predictions_are_independent_across_flows(self):
        class PerFlowClassifier:
            def predict(self, features):
                if features["flow_id"] == 1:
                    return PredictionReportingTests.prediction(
                        "Web browsing", 0.7
                    )
                return PredictionReportingTests.prediction(
                    "File transfer", 0.8, "High"
                )

        final = build_final_flow_predictions(
            [self.flow(1), self.flow(2)],
            {
                1: self.features(1, 3, 300),
                2: self.features(2, 4, 400),
            },
            PerFlowClassifier(),
            EvidenceCorrelator(),
            self.context(),
        )

        self.assertEqual(
            prediction_distribution(final),
            {"Web browsing": 1, "File transfer": 1},
        )

    def test_final_insufficient_evidence_result_is_preserved(self):
        class InsufficientClassifier:
            def predict(self, features):
                return PredictionReportingTests.prediction(
                    "Unknown / Insufficient evidence",
                    0.0,
                    "Insufficient",
                    insufficient=True,
                )

        final = build_final_flow_predictions(
            [self.flow(1)],
            {1: self.features(1, 1, 100)},
            InsufficientClassifier(),
            EvidenceCorrelator(),
            self.context(),
        )

        self.assertEqual(final[0]["prediction_status"], "success")
        self.assertTrue(final[0]["insufficient_evidence"])
        self.assertEqual(final[0]["confidence"], 0.0)
        self.assertEqual(
            final[0]["predicted_communication_type"],
            "Unknown / Insufficient evidence",
        )


class CaptureTimingTests(unittest.TestCase):
    def test_capture_with_no_packets_has_zero_rates_and_active_duration(self):
        tracker = TrafficCharacteristics()
        start = datetime(2026, 11, 25, 12, 0, 0)
        summary = tracker.get_summary(start, start + timedelta(seconds=10))

        self.assertEqual(summary["total_packets"], 0)
        self.assertEqual(summary["capture_wall_clock_duration_seconds"], 10)
        self.assertEqual(
            summary["capture_active_packet_observation_duration_seconds"], 0
        )
        self.assertEqual(summary["whole_capture_packet_rate_per_second"], 0)
        self.assertEqual(
            summary["capture_active_observation_packet_rate_per_second"], 0
        )
        self.assertEqual(summary["packet_rate_timeline"], [])
        self.assertEqual(prediction_distribution([]), {})

    def test_short_packet_burst_is_separate_from_wall_clock_capture(self):
        tracker = TrafficCharacteristics()
        start = datetime(2026, 11, 25, 12, 0, 0)
        for offset in (20, 21, 22):
            tracker.update({
                "timestamp": (start + timedelta(seconds=offset)).isoformat(),
                "size": 100,
            }, "Outbound")

        summary = tracker.get_summary(start, start + timedelta(seconds=100))

        self.assertEqual(summary["capture_wall_clock_duration_seconds"], 100)
        self.assertEqual(
            summary["capture_active_packet_observation_duration_seconds"], 2
        )
        self.assertEqual(summary["whole_capture_packet_rate_per_second"], 0.03)
        self.assertEqual(
            summary["capture_active_observation_packet_rate_per_second"], 1.5
        )
        self.assertEqual(
            [bucket["packet_count"] for bucket in summary["packet_rate_timeline"]],
            [1, 1, 1],
        )

    def test_packet_size_gap_and_rate_distributions_use_observed_packets(self):
        tracker = TrafficCharacteristics()
        start = datetime(2026, 11, 25, 12, 0, 0)
        for offset, size in ((0, 60), (0.2, 100), (7, 1600)):
            tracker.update({
                "timestamp": (start + timedelta(seconds=offset)).isoformat(),
                "size": size,
            }, "Outbound")

        summary = tracker.get_summary()
        characteristics = summary
        self.assertEqual(characteristics["packet_size_distribution"]["0-63 B"], 1)
        self.assertEqual(characteristics["packet_size_distribution"]["64-127 B"], 1)
        self.assertEqual(characteristics["packet_size_distribution"][">1517 B"], 1)
        self.assertEqual(
            characteristics["inter_packet_gap_distribution"]["0.1-1 s"], 1
        )
        self.assertEqual(
            characteristics["inter_packet_gap_distribution"][">5 s"], 1
        )
        self.assertEqual(len(characteristics["packet_rate_timeline"]), 8)
        self.assertEqual(
            sum(bucket["packet_count"] for bucket in characteristics["packet_rate_timeline"]),
            3,
        )


class MainCaptureTests(unittest.TestCase):
    def run_capture_in_directory(self, directory, sniff_callback):
        export_dir = directory / "exports"
        args = SimpleNamespace(
            interface=None,
            duration=1,
            timeout=60,
            model=str(directory / "missing-model.joblib"),
            iscx_model=None,
            database=str(directory / "nyx.db"),
            export_dir=str(export_dir),
        )
        with patch("main.sniff", side_effect=sniff_callback):
            run_capture(args)
        with (export_dir / "summary.json").open(encoding="utf-8") as handle:
            summary = json.load(handle)
        with (export_dir / "final_flow_predictions.json").open(
            encoding="utf-8"
        ) as handle:
            final_predictions = json.load(handle)
        return export_dir, summary, final_predictions

    def start_managed_capture(
        self,
        directory,
        packets,
        capacity,
        pause_after_first=False,
        capture_finished_callback=None,
    ):
        state = {
            "first_packet_delivered": threading.Event(),
            "producer_gate": threading.Event(),
            "producer_finished": threading.Event(),
            "producer_release": threading.Event(),
            "sniffer_stopped": threading.Event(),
            "results": [],
            "errors": [],
        }
        if not pause_after_first:
            state["producer_gate"].set()

        class FakeAsyncSniffer:
            def __init__(self, *, prn, started_callback, **_kwargs):
                self.prn = prn
                self.started_callback = started_callback
                self.running = False
                self.continue_sniff = False
                self.thread = None

            def start(self):
                self.running = True

                def produce():
                    self.started_callback()
                    self.continue_sniff = True
                    for index, packet in enumerate(packets):
                        self.prn(packet)
                        if index == 0:
                            state["first_packet_delivered"].set()
                            if pause_after_first:
                                state["producer_gate"].wait(2)
                    state["producer_finished"].set()
                    state["producer_release"].wait(2)
                    self.running = False

                self.thread = threading.Thread(target=produce)
                self.thread.start()

            def stop(self, join=False):
                self.continue_sniff = False
                state["sniffer_stopped"].set()
                state["producer_release"].set()
                self.running = False

        args = SimpleNamespace(
            interface="test-interface",
            duration=0,
            timeout=60,
            model=str(directory / "missing-model.joblib"),
            iscx_model=None,
            database=str(directory / "nyx.db"),
            export_dir=str(directory / "exports"),
            capture_queue_capacity=capacity,
        )
        stop_event = threading.Event()
        patcher = patch("main.AsyncSniffer", new=FakeAsyncSniffer)
        patcher.start()
        self.addCleanup(patcher.stop)

        def run():
            try:
                state["results"].append(run_capture(
                    args,
                    stop_event=stop_event,
                    capture_finished_callback=capture_finished_callback,
                ))
            except Exception as exc:
                state["errors"].append(exc)

        state["stop_event"] = stop_event
        state["runner"] = threading.Thread(target=run)
        state["patcher"] = patcher
        state["runner"].start()
        return state

    def finish_managed_capture(self, state):
        self.assertTrue(state["producer_finished"].wait(2))
        state["stop_event"].set()
        self.assertTrue(state["sniffer_stopped"].wait(2))
        state["runner"].join(5)
        state["patcher"].stop()
        self.assertFalse(state["runner"].is_alive())
        self.assertEqual(state["errors"], [])
        self.assertEqual(len(state["results"]), 1)
        return state["results"][0]

    def test_empty_capture_exports_zero_durations_and_empty_distributions(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            export_dir, summary, final_predictions = self.run_capture_in_directory(
                directory, lambda **kwargs: None
            )
            self.assertTrue((export_dir / "intelligence.json").exists())

        self.assertEqual(summary["total_packets"], 0)
        self.assertEqual(summary["prediction_event_distribution"], {})
        self.assertEqual(
            summary["final_completed_flow_prediction_distribution"], {}
        )
        self.assertEqual(
            summary["capture_active_packet_observation_duration_seconds"], 0
        )
        self.assertEqual(
            summary["capture_active_observation_packet_rate_per_second"], 0
        )
        self.assertEqual(final_predictions, [])

    def test_controlled_capture_stops_sniffer_and_returns_pipeline_results(self):
        stop_event = threading.Event()
        started = threading.Event()
        updates = []
        instances = []
        packet = IP(src="10.0.0.1", dst="8.8.8.8") / UDP(
            sport=12345, dport=443
        ) / b"managed capture"
        packet.time = time.time()

        class FakeAsyncSniffer:
            def __init__(self, *, prn, started_callback, **_kwargs):
                self.prn = prn
                self.started_callback = started_callback
                self.running = False
                self.continue_sniff = False
                self.thread = None
                self.stopped = threading.Event()
                instances.append(self)

            def start(self):
                self.running = True

                def capture_packet():
                    self.started_callback()
                    self.continue_sniff = True
                    self.prn(packet)
                    self.stopped.wait(1)
                    self.running = False

                self.thread = threading.Thread(target=capture_packet)
                self.thread.start()

            def stop(self, join=False):
                self.continue_sniff = False
                self.stopped.set()

            def join(self):
                self.thread.join()

        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            args = SimpleNamespace(
                interface="test-interface",
                duration=0,
                timeout=60,
                model=str(directory / "missing-model.joblib"),
                iscx_model=None,
                database=str(directory / "nyx.db"),
                export_dir=str(directory / "exports"),
            )
            timer = threading.Timer(0.05, stop_event.set)
            timer.start()
            with patch("main.AsyncSniffer", FakeAsyncSniffer):
                results = run_capture(
                    args,
                    stop_event=stop_event,
                    update_callback=updates.append,
                    started_callback=started.set,
                )
            timer.join()

        self.assertTrue(started.is_set())
        self.assertEqual(results["summary"]["total_packets"], 1)
        self.assertEqual(
            results["summary"]["packet_accounting"]["packets_captured"], 1
        )
        self.assertEqual(len(results["flows"]), 1)
        self.assertEqual(results["flows"][0]["packet_count"], 1)
        self.assertIsNone(results["capture_error"])
        self.assertTrue(updates)
        self.assertEqual(updates[0]["packet"]["protocol"], "UDP")
        self.assertEqual(len(updates[0]["packets"]), 1)
        self.assertEqual(updates[0]["packets"][0]["packet_number"], updates[0]["packet"]["packet_number"])
        self.assertNotIn("payload", updates[0]["packet"])
        self.assertTrue(instances)
        self.assertFalse(instances[0].thread.is_alive())

    def test_stop_waits_until_async_sniffer_can_accept_stop(self):
        stop_event = threading.Event()
        observed = {"premature_stop_calls": 0, "stop_calls": 0}

        class StartupRaceAsyncSniffer:
            def __init__(self, *, started_callback, **_kwargs):
                self.started_callback = started_callback
                self.running = False
                self.continue_sniff = False
                self.thread = None

            def start(self):
                self.running = True

                def capture():
                    self.started_callback()
                    time.sleep(0.05)
                    self.continue_sniff = True
                    while self.continue_sniff:
                        time.sleep(0.001)
                    self.running = False

                self.thread = threading.Thread(target=capture)
                self.thread.start()

            def stop(self, join=False):
                if not self.continue_sniff:
                    observed["premature_stop_calls"] += 1
                    return
                observed["stop_calls"] += 1
                self.continue_sniff = False

        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            args = SimpleNamespace(
                interface="test-interface",
                duration=0,
                timeout=60,
                model=str(directory / "missing-model.joblib"),
                iscx_model=None,
                database=str(directory / "nyx.db"),
                export_dir=str(directory / "exports"),
            )
            with (
                patch("main.AsyncSniffer", StartupRaceAsyncSniffer),
                patch("main.CAPTURE_STOP_TIMEOUT_SECONDS", 0.25),
            ):
                results = run_capture(
                    args,
                    stop_event=stop_event,
                    started_callback=stop_event.set,
                )

        self.assertEqual(observed["premature_stop_calls"], 0)
        self.assertEqual(observed["stop_calls"], 1)
        self.assertIsNone(results["capture_error"])

    def test_managed_capture_drains_fast_packet_burst(self):
        packets = [
            IP(src="10.0.0.1", dst="8.8.8.8") / UDP(
                sport=12345, dport=443
            ) / str(index).encode()
            for index in range(12)
        ]
        for index, packet in enumerate(packets):
            packet.time = time.time() + index * 0.001

        with tempfile.TemporaryDirectory() as temporary_directory:
            state = self.start_managed_capture(
                Path(temporary_directory), packets, capacity=32
            )
            result = self.finish_managed_capture(state)

        accounting = result["summary"]["packet_accounting"]
        self.assertEqual(accounting["packets_delivered_to_capture_callback"], 12)
        self.assertEqual(accounting["packets_enqueued"], 12)
        self.assertEqual(accounting["queue_overflow_drops"], 0)
        self.assertEqual(accounting["packets_dequeued_for_processing"], 12)
        self.assertEqual(accounting["packets_with_final_outcome"], 12)
        self.assertEqual(accounting["packets_remaining_at_shutdown"], 0)
        self.assertEqual(len(result["prediction_outcomes"]), 12)

    def test_managed_capture_reports_queue_delay_with_slow_consumer(self):
        packets = [
            IP(src="10.0.0.1", dst="8.8.8.8") / UDP(
                sport=12345, dport=443
            ) / str(index).encode()
            for index in range(8)
        ]
        for index, packet in enumerate(packets):
            packet.time = time.time() + index * 0.001
        original_analyze_packet = analyze_packet

        def slow_analyze(packet):
            time.sleep(0.005)
            return original_analyze_packet(packet)

        with tempfile.TemporaryDirectory() as temporary_directory:
            with patch("main.analyze_packet", side_effect=slow_analyze):
                state = self.start_managed_capture(
                    Path(temporary_directory), packets, capacity=16
                )
                result = self.finish_managed_capture(state)

        accounting = result["summary"]["packet_accounting"]
        self.assertEqual(accounting["packets_enqueued"], len(packets))
        self.assertEqual(accounting["packets_with_final_outcome"], len(packets))
        self.assertGreater(accounting["max_queue_depth"], 0)
        self.assertGreater(
            accounting["packet_processing_duration_seconds_total"], 0
        )
        self.assertGreater(accounting["packets_processed_per_second"], 0)
        self.assertGreater(
            accounting["average_queue_processing_delay_seconds"], 0
        )

    def test_managed_capture_counts_exact_application_queue_overflow(self):
        packets = [
            IP(src="10.0.0.1", dst="8.8.8.8") / UDP(
                sport=12345, dport=443
            ) / str(index).encode()
            for index in range(6)
        ]
        for index, packet in enumerate(packets):
            packet.time = time.time() + index * 0.001
        processing_started = threading.Event()
        release_processing = threading.Event()
        original_analyze_packet = analyze_packet

        def blocked_analyze(packet):
            if not processing_started.is_set():
                processing_started.set()
                release_processing.wait(3)
            return original_analyze_packet(packet)

        with tempfile.TemporaryDirectory() as temporary_directory:
            with patch("main.analyze_packet", side_effect=blocked_analyze):
                state = self.start_managed_capture(
                    Path(temporary_directory),
                    packets,
                    capacity=2,
                    pause_after_first=True,
                )
                self.assertTrue(state["first_packet_delivered"].wait(2))
                self.assertTrue(processing_started.wait(2))
                state["producer_gate"].set()
                self.assertTrue(state["producer_finished"].wait(2))
                state["stop_event"].set()
                self.assertTrue(state["sniffer_stopped"].wait(2))
                release_processing.set()
                state["runner"].join(5)
                state["patcher"].stop()

        self.assertFalse(state["runner"].is_alive())
        self.assertEqual(state["errors"], [])
        accounting = state["results"][0]["summary"]["packet_accounting"]
        self.assertEqual(accounting["capture_queue_capacity"], 2)
        self.assertEqual(accounting["packets_delivered_to_capture_callback"], 6)
        self.assertEqual(accounting["packets_enqueued"], 3)
        self.assertEqual(accounting["queue_overflow_drops"], 3)
        self.assertEqual(accounting["packets_dequeued_for_processing"], 3)
        self.assertEqual(accounting["packets_with_final_outcome"], 3)
        self.assertEqual(len(state["results"][0]["prediction_outcomes"]), 3)
        self.assertIsNone(accounting["driver_drop_count"])
        self.assertFalse(accounting["driver_drop_statistics_available"])

    def test_stop_drains_multiple_packets_already_queued(self):
        packets = [
            IP(src="10.0.0.1", dst="8.8.8.8") / UDP(
                sport=12345, dport=443
            ) / str(index).encode()
            for index in range(6)
        ]
        for index, packet in enumerate(packets):
            packet.time = time.time() + index * 0.001
        processing_started = threading.Event()
        release_processing = threading.Event()
        original_analyze_packet = analyze_packet

        def blocked_analyze(packet):
            if not processing_started.is_set():
                processing_started.set()
                release_processing.wait(3)
            return original_analyze_packet(packet)

        with tempfile.TemporaryDirectory() as temporary_directory:
            with patch("main.analyze_packet", side_effect=blocked_analyze):
                state = self.start_managed_capture(
                    Path(temporary_directory),
                    packets,
                    capacity=8,
                    pause_after_first=True,
                )
                self.assertTrue(state["first_packet_delivered"].wait(2))
                self.assertTrue(processing_started.wait(2))
                state["producer_gate"].set()
                self.assertTrue(state["producer_finished"].wait(2))
                state["stop_event"].set()
                self.assertTrue(state["sniffer_stopped"].wait(2))
                release_processing.set()
                state["runner"].join(5)
                state["patcher"].stop()

        self.assertFalse(state["runner"].is_alive())
        self.assertEqual(state["errors"], [])
        accounting = state["results"][0]["summary"]["packet_accounting"]
        self.assertEqual(accounting["packets_enqueued"], 6)
        self.assertEqual(accounting["packets_dequeued_for_processing"], 6)
        self.assertEqual(accounting["packets_with_final_outcome"], 6)
        self.assertEqual(accounting["packets_remaining_at_shutdown"], 0)
        self.assertEqual(len(state["results"][0]["prediction_outcomes"]), 6)

    def test_managed_capture_stops_cleanly_with_empty_queue(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            state = self.start_managed_capture(
                Path(temporary_directory), [], capacity=4
            )
            result = self.finish_managed_capture(state)

        accounting = result["summary"]["packet_accounting"]
        self.assertEqual(accounting["packets_enqueued"], 0)
        self.assertEqual(accounting["packets_dequeued_for_processing"], 0)
        self.assertEqual(accounting["current_queue_depth"], 0)
        self.assertEqual(accounting["packets_remaining_at_shutdown"], 0)
        self.assertEqual(result["prediction_outcomes"], [])

    def test_stop_during_packet_processing_still_records_final_outcome(self):
        packet = IP(src="10.0.0.1", dst="8.8.8.8") / UDP(
            sport=12345, dport=443
        ) / b"blocked processing"
        packet.time = time.time()
        processing_started = threading.Event()
        capture_finished = threading.Event()
        release_processing = threading.Event()
        original_analyze_packet = analyze_packet

        def blocked_analyze(value):
            processing_started.set()
            release_processing.wait(3)
            return original_analyze_packet(value)

        with tempfile.TemporaryDirectory() as temporary_directory:
            with patch("main.analyze_packet", side_effect=blocked_analyze):
                state = self.start_managed_capture(
                    Path(temporary_directory),
                    [packet],
                    capacity=4,
                    capture_finished_callback=capture_finished.set,
                )
                self.assertTrue(processing_started.wait(2))
                state["stop_event"].set()
                self.assertTrue(state["sniffer_stopped"].wait(2))
                self.assertTrue(capture_finished.wait(2))
                self.assertTrue(state["runner"].is_alive())
                release_processing.set()
                state["runner"].join(5)
                state["patcher"].stop()

        self.assertFalse(state["runner"].is_alive())
        self.assertEqual(state["errors"], [])
        accounting = state["results"][0]["summary"]["packet_accounting"]
        self.assertEqual(accounting["packets_enqueued"], 1)
        self.assertEqual(accounting["packets_with_final_outcome"], 1)
        self.assertEqual(len(state["results"][0]["prediction_outcomes"]), 1)

    def test_stop_request_stops_sniffer_while_packet_processing_is_blocked(self):
        stop_event = threading.Event()
        processing_started = threading.Event()
        release_processing = threading.Event()
        sniffer_stopped = threading.Event()
        packet = IP(src="10.0.0.1", dst="8.8.8.8") / UDP(
            sport=12345, dport=443
        ) / b"managed capture"
        packet.time = time.time()

        class FakeAsyncSniffer:
            def __init__(self, *, prn, started_callback, **_kwargs):
                self.prn = prn
                self.started_callback = started_callback
                self.running = False
                self.continue_sniff = False
                self.thread = None

            def start(self):
                self.running = True

                def capture_packet():
                    self.started_callback()
                    self.continue_sniff = True
                    self.prn(packet)
                    sniffer_stopped.wait(2)
                    self.running = False

                self.thread = threading.Thread(target=capture_packet)
                self.thread.start()

            def stop(self, join=False):
                self.continue_sniff = False
                sniffer_stopped.set()

            def join(self):
                self.thread.join()

        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            args = SimpleNamespace(
                interface="test-interface",
                duration=0,
                timeout=60,
                model=str(directory / "missing-model.joblib"),
                iscx_model=None,
                database=str(directory / "nyx.db"),
                export_dir=str(directory / "exports"),
            )

            def blocked_analyze(_packet):
                processing_started.set()
                release_processing.wait(2)
                return analyze_packet(_packet)

            runner = threading.Thread(
                target=run_capture,
                args=(args,),
                kwargs={"stop_event": stop_event},
            )
            with (
                patch("main.AsyncSniffer", FakeAsyncSniffer),
                patch("main.analyze_packet", side_effect=blocked_analyze),
            ):
                runner.start()
                self.assertTrue(processing_started.wait(1))
                stop_event.set()
                self.assertTrue(sniffer_stopped.wait(1))
                release_processing.set()
                runner.join(5)

        self.assertFalse(runner.is_alive())

    def test_timed_capture_marks_packet_collection_complete(self):
        finished = threading.Event()
        started = threading.Event()
        sniffer_options = []

        class TimedAsyncSniffer:
            def __init__(self, *, prn, started_callback, **kwargs):
                self.prn = prn
                self.started_callback = started_callback
                self.running = False
                self.continue_sniff = False
                self.thread = None
                sniffer_options.append(kwargs)

            def start(self):
                self.running = True

                def finish_window():
                    self.started_callback()
                    self.continue_sniff = True
                    time.sleep(0.01)
                    self.running = False

                self.thread = threading.Thread(target=finish_window)
                self.thread.start()

            def stop(self, join=False):
                self.running = False

            def join(self):
                self.thread.join()

        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            args = SimpleNamespace(
                interface="test-interface",
                duration=2,
                timeout=60,
                model=str(directory / "missing-model.joblib"),
                iscx_model=None,
                database=str(directory / "nyx.db"),
                export_dir=str(directory / "exports"),
            )
            with patch("main.AsyncSniffer", TimedAsyncSniffer):
                run_capture(
                    args,
                    stop_event=threading.Event(),
                    started_callback=started.set,
                    capture_finished_callback=finished.set,
                )

        self.assertTrue(started.is_set())
        self.assertTrue(finished.is_set())
        self.assertEqual(sniffer_options[0]["timeout"], 2)

    def test_pcap_export_records_original_packet_bytes_and_timestamp(self):
        packet = Ether() / IP(src="192.0.2.1", dst="198.51.100.2") / TCP(
            sport=43210, dport=443, flags="S"
        )
        packet.time = 1700000000.123456

        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            pcap_path = directory / "exports" / "captures" / "session.pcap"
            args = SimpleNamespace(
                interface=None,
                duration=1,
                timeout=60,
                model=str(directory / "missing-model.joblib"),
                iscx_model=None,
                database=str(directory / "nyx.db"),
                export_dir=str(directory / "exports"),
                pcap_path=str(pcap_path),
            )
            with patch(
                "main.sniff",
                side_effect=lambda *, prn, **_kwargs: prn(packet),
            ):
                results = run_capture(args)

            self.assertTrue(pcap_path.is_file())
            self.assertEqual(results["summary"]["pcap_export"]["packet_count"], 1)
            self.assertTrue(results["summary"]["pcap_export"]["available"])
            with PcapReader(str(pcap_path)) as reader:
                recorded = next(iter(reader))
            self.assertEqual(bytes(recorded), bytes(packet))
            self.assertAlmostEqual(float(recorded.time), 1700000000.123456, places=5)

    def test_packet_history_and_final_flow_exports_have_separate_counts(self):
        def capture_two_packets(**kwargs):
            first = IP(src="10.0.0.1", dst="8.8.8.8") / UDP(
                sport=12345, dport=443
            ) / b"first"
            first.time = time.time()
            second = IP(src="10.0.0.1", dst="8.8.8.8") / UDP(
                sport=12345, dport=443
            ) / b"second"
            second.time = first.time + 0.01
            kwargs["prn"](first)
            kwargs["prn"](second)

        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            export_dir, summary, final_predictions = self.run_capture_in_directory(
                directory, capture_two_packets
            )
            with (export_dir / "flows.csv").open(
                newline="", encoding="utf-8"
            ) as handle:
                flow_rows = list(csv.DictReader(handle))
            with (export_dir / "intelligence.json").open(
                encoding="utf-8"
            ) as handle:
                prediction_events = json.load(handle)

        self.assertEqual(len(prediction_events), 2)
        self.assertEqual(len(final_predictions), 1)
        self.assertEqual(
            summary["prediction_event_distribution"],
            {"Unknown / Insufficient evidence": 2},
        )
        self.assertEqual(
            summary["final_completed_flow_prediction_distribution"],
            {"Unknown / Insufficient evidence": 1},
        )
        self.assertTrue(final_predictions[0]["insufficient_evidence"])
        self.assertEqual(final_predictions[0]["confidence"], 0)
        self.assertEqual(len(flow_rows), 1)
        self.assertEqual(flow_rows[0]["packet_count"], "2")
        self.assertTrue(flow_rows[0]["first_packet_timestamp"])
        self.assertTrue(flow_rows[0]["last_packet_timestamp"])

    def test_endpoint_exports_separate_first_observed_and_canonical_order(self):
        def capture_opposite_canonical_order(**kwargs):
            first = IP(src="192.168.29.182", dst="104.29.138.214") / UDP(
                sport=52288, dport=19335
            ) / b"first"
            first.time = time.time()
            reverse = IP(src="104.29.138.214", dst="192.168.29.182") / UDP(
                sport=19335, dport=52288
            ) / b"reverse"
            reverse.time = first.time + 0.01
            kwargs["prn"](first)
            kwargs["prn"](reverse)

        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            export_dir, summary, final_predictions = self.run_capture_in_directory(
                directory, capture_opposite_canonical_order
            )
            with (export_dir / "flows.csv").open(
                newline="", encoding="utf-8"
            ) as handle:
                flow_rows = list(csv.DictReader(handle))
            with (export_dir / "intelligence.json").open(
                encoding="utf-8"
            ) as handle:
                events = json.load(handle)

        expected_source = ["192.168.29.182", 52288]
        expected_destination = ["104.29.138.214", 19335]
        expected_canonical_1 = ["104.29.138.214", 19335]
        expected_canonical_2 = ["192.168.29.182", 52288]

        self.assertEqual(summary["packet_accounting"]["packets_added_to_tracked_flows"], 2)
        self.assertEqual(len(flow_rows), 1)
        self.assertEqual(flow_rows[0]["flow_id"], "1")
        self.assertEqual(flow_rows[0]["packet_count"], "2")
        self.assertEqual(flow_rows[0]["source_ip"], expected_source[0])
        self.assertEqual(int(flow_rows[0]["source_port"]), expected_source[1])
        self.assertEqual(flow_rows[0]["destination_ip"], expected_destination[0])
        self.assertEqual(
            int(flow_rows[0]["destination_port"]), expected_destination[1]
        )
        self.assertEqual(len(events), 2)
        self.assertEqual(len(final_predictions), 1)

        for record in events + final_predictions:
            self.assertEqual(record["source"], expected_source)
            self.assertEqual(record["destination"], expected_destination)
            self.assertEqual(record["canonical_endpoint_1"], expected_canonical_1)
            self.assertEqual(record["canonical_endpoint_2"], expected_canonical_2)
            self.assertEqual(
                record["supporting_features"]["source_ip"], expected_source[0]
            )
            self.assertEqual(
                record["supporting_features"]["source_port"], expected_source[1]
            )
            self.assertEqual(
                record["supporting_features"]["destination_ip"],
                expected_destination[0],
            )
            self.assertEqual(
                record["supporting_features"]["destination_port"],
                expected_destination[1],
            )
        self.assertEqual(
            final_predictions[0]["source_ip"], expected_source[0]
        )
        self.assertEqual(final_predictions[0]["source_port"], expected_source[1])
        self.assertEqual(
            final_predictions[0]["destination_ip"], expected_destination[0]
        )
        self.assertEqual(
            final_predictions[0]["destination_port"], expected_destination[1]
        )

    def test_packet_accounting_records_skips_errors_and_continues_capture(self):
        class FailSecondPredictionClassifier:
            def __init__(self):
                self.calls = 0

            def load(self, path):
                return True

            def predict(self, features):
                self.calls += 1
                if self.calls == 2:
                    raise RuntimeError("simulated packet prediction failure")
                if features["packet_count"] == 1:
                    return {
                        "communication_type": "Unknown / Insufficient evidence",
                        "confidence": 0.0,
                        "confidence_category": "Insufficient",
                        "insufficient_evidence": True,
                        "model_available": True,
                        "limitations": ["One packet is insufficient."],
                    }
                return {
                    "communication_type": "File transfer",
                    "confidence": 0.83,
                    "confidence_category": "High",
                    "insufficient_evidence": False,
                    "model_available": True,
                    "limitations": ["Test prediction."],
                }

        classifier = FailSecondPredictionClassifier()

        def capture_packets(**kwargs):
            start = time.time()
            packets = [
                IP(src="10.0.0.1", dst="8.8.8.8") / ICMP(),
                IP(src="10.0.0.1", dst="8.8.8.8") / UDP(
                    sport=12345, dport=443
                ) / b"first",
                IP(src="10.0.0.1", dst="8.8.8.8") / UDP(
                    sport=12345, dport=443
                ) / b"second",
                IP(src="10.0.0.1", dst="8.8.8.8") / UDP(
                    sport=12345, dport=443
                ) / b"third",
            ]
            for index, packet in enumerate(packets):
                packet.time = start + index * 0.01
                kwargs["prn"](packet)

        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            with patch("main.TrafficClassifier", return_value=classifier):
                export_dir, summary, final_predictions = (
                    self.run_capture_in_directory(directory, capture_packets)
                )
            with (export_dir / "prediction_outcomes.json").open(
                encoding="utf-8"
            ) as handle:
                outcomes = json.load(handle)
            with (export_dir / "intelligence.json").open(
                encoding="utf-8"
            ) as handle:
                events = json.load(handle)

        accounting = summary["packet_accounting"]
        self.assertEqual(accounting["packets_captured"], 4)
        self.assertEqual(accounting["packets_parsed"], 4)
        self.assertEqual(accounting["packets_added_to_tracked_flows"], 3)
        self.assertEqual(accounting["prediction_attempts"], 3)
        self.assertEqual(accounting["classifier_invocations"], 3)
        self.assertEqual(accounting["successful_predictions"], 2)
        self.assertEqual(accounting["skipped_predictions"], {
            "unsupported_protocol": 1,
        })
        self.assertEqual(accounting["prediction_errors"], 1)
        self.assertEqual(
            accounting["prediction_errors_by_stage"], {"classifier": 1}
        )
        self.assertEqual([outcome["outcome"] for outcome in outcomes], [
            "skipped", "predicted", "error", "predicted",
        ])
        self.assertEqual(len(events), 2)
        self.assertEqual(len(final_predictions), 1)
        self.assertEqual(
            final_predictions[0]["predicted_communication_type"],
            "File transfer",
        )
        self.assertEqual(final_predictions[0]["supporting_features"]["packet_count"], 3)
        self.assertEqual(final_predictions[0]["confidence"], 0.83)


class ScenarioBClassifierTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model_path = Path(__file__).resolve().parents[1] / "nyx_traffic_model_15features.pkl"
        cls.classifier = ScenarioBTrafficClassifier(cls.model_path)

    def test_saved_model_feature_order_matches_inference_contract(self):
        self.assertEqual(
            tuple(self.classifier.model.feature_names_in_),
            SCENARIO_B_FEATURE_NAMES,
        )

    def test_single_row_inference_uses_serial_classifier_execution(self):
        self.assertEqual(self.classifier.model.named_steps["classifier"].n_jobs, 1)

    def test_one_packet_flow_is_not_classified(self):
        result = self.classifier.predict({
            "packet_count": 1,
            "duration": 0,
        })
        self.assertTrue(result["insufficient_evidence"])
        self.assertEqual(result["class_probabilities"], {})

    def test_saved_model_loads_and_predicts_dataset_shaped_input(self):
        dataset_path = Path(__file__).resolve().parents[1] / "scenario_b_15s_cleaned.csv"
        with dataset_path.open(newline="", encoding="utf-8") as handle:
            row = next(csv.DictReader(handle))
        features = {
            name: float(row[name])
            for name in SCENARIO_B_FEATURE_NAMES
        }
        features["packet_count"] = 2

        result = self.classifier.predict(features)

        self.assertFalse(result["insufficient_evidence"])
        self.assertIn(result["predicted_class"], self.classifier.model.classes_)
        self.assertAlmostEqual(sum(result["class_probabilities"].values()), 1.0)

    def test_batch_prediction_keeps_results_in_input_order(self):
        features = {
            "packet_count": 2,
            "duration": 1.0,
            "flowPktsPerSecond": 2.0,
            "flowBytesPerSecond": 100.0,
            "min_flowiat": 0.5,
            "max_flowiat": 0.5,
            "mean_flowiat": 0.5,
            "std_flowiat": 0.0,
        }

        results = self.classifier.predict_many([
            features,
            {"packet_count": 1},
            features,
        ])

        self.assertEqual(len(results), 3)
        self.assertEqual(results[0], results[2])
        self.assertTrue(results[1]["insufficient_evidence"])


class PatternTests(unittest.TestCase):
    def test_burst_and_alert_deduplication(self):
        analyzer = TrafficPatternAnalyzer()
        now = datetime.now()
        alerts = []
        for i in range(25):
            data = packet_data(now + timedelta(milliseconds=i * 100), dst_port=5555, size=1400)
            alerts.extend(analyzer.analyze(data, "Outbound"))
        burst_alerts = [a for a in alerts if a["type"] == "LARGE_PACKET_BURST"]
        self.assertTrue(burst_alerts)
        self.assertLessEqual(len({a["timestamp"] for a in burst_alerts}), 25)

    def test_repeated_dns_alert_and_cleanup(self):
        analyzer = TrafficPatternAnalyzer(flow_timeout=10)
        now = datetime.now()
        alerts = []
        for i in range(31):
            data = packet_data(now + timedelta(seconds=i), protocol="UDP", dst_port=53)
            data.update({"is_dns": True, "dns_query": "suspicious.example"})
            alerts.extend(analyzer.analyze(data, "Outbound"))
        self.assertTrue(any(a["type"] == "HIGH_DNS_QUERY_FREQUENCY" for a in alerts))
        before = len(analyzer.flows)
        analyzer.cleanup(now.timestamp() + 1000)
        self.assertLessEqual(len(analyzer.flows), before)


class ClassifierTests(unittest.TestCase):
    def test_training_prediction_evaluation_and_loading(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            dataset = directory / "labeled.csv"
            model = directory / "model.joblib"
            rows = []
            for index, label in enumerate(("Web browsing", "File transfer", "Web browsing", "File transfer") * 8):
                rows.append({
                    "packet_count": 20 if label == "Web browsing" else 100,
                    "total_bytes": 500 if label == "Web browsing" else 100000,
                    "duration_seconds": 2 if label == "Web browsing" else 30,
                    "communication_type": label,
                })
            with dataset.open("w", newline="", encoding="utf-8") as handle:
                writer = csv.DictWriter(handle, fieldnames=rows[0].keys())
                writer.writeheader()
                writer.writerows(rows)
            classifier = TrafficClassifier().train(str(dataset))
            classifier.save(model)
            loaded = TrafficClassifier()
            self.assertTrue(loaded.load(model))
            prediction = loaded.predict({"packet_count": 20, "total_bytes": 500, "duration_seconds": 2})
            self.assertIn(prediction["communication_type"], ("Web browsing", "File transfer", "Unknown / Insufficient evidence"))
            self.assertEqual(set(prediction["probabilities"]), {
                "Web browsing", "File transfer",
            })
            self.assertAlmostEqual(sum(prediction["probabilities"].values()), 1.0)
            self.assertIn(prediction["classification_status"], {
                "classified", "ambiguous", "low_confidence", "insufficient_evidence",
            })
            metrics = loaded.evaluate(str(dataset))
            self.assertIn("accuracy", metrics)

    def test_missing_model_and_feature_handling(self):
        classifier = TrafficClassifier(model_path="missing.joblib")
        self.assertFalse(classifier.load("missing.joblib"))
        prediction = classifier.predict({})
        self.assertFalse(prediction["model_available"])
        self.assertEqual(prediction["communication_type"], "Unknown / Insufficient evidence")


class StorageTests(unittest.TestCase):
    def test_json_export_converts_non_finite_numbers_to_null(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "snapshot.json"
            export_json(path, {
                "finite": 1.5,
                "positive_infinity": float("inf"),
                "negative_infinity": float("-inf"),
                "not_a_number": float("nan"),
                "nested": [float("inf")],
            })

            def reject_non_json_constant(value):
                self.fail(f"Invalid JSON constant: {value}")

            result = json.loads(
                path.read_text(encoding="utf-8"),
                parse_constant=reject_non_json_constant,
            )

        self.assertEqual(result["finite"], 1.5)
        self.assertIsNone(result["positive_infinity"])
        self.assertIsNone(result["negative_infinity"])
        self.assertIsNone(result["not_a_number"])
        self.assertEqual(result["nested"], [None])

    def test_existing_database_schema_is_extended_for_capture_and_flow_details(self):
        with tempfile.TemporaryDirectory() as directory:
            database_path = Path(directory) / "existing.db"
            connection = sqlite3.connect(str(database_path))
            connection.executescript("""
                CREATE TABLE captures (
                    capture_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    start_time TEXT NOT NULL,
                    end_time TEXT,
                    total_packets INTEGER DEFAULT 0,
                    total_bytes INTEGER DEFAULT 0,
                    active_flows INTEGER DEFAULT 0,
                    completed_flows INTEGER DEFAULT 0
                );
                CREATE TABLE flows (
                    flow_id INTEGER PRIMARY KEY,
                    capture_id INTEGER,
                    protocol TEXT,
                    endpoint_1 TEXT,
                    endpoint_2 TEXT,
                    first_seen TEXT,
                    last_seen TEXT,
                    packet_count INTEGER,
                    total_bytes INTEGER,
                    payload_bytes INTEGER,
                    features_json TEXT,
                    status TEXT
                );
            """)
            connection.close()

            storage = NyxStorage(database_path)
            capture_columns = {
                row["name"]
                for row in storage.connection.execute("PRAGMA table_info(captures)")
            }
            flow_columns = {
                row["name"]
                for row in storage.connection.execute("PRAGMA table_info(flows)")
            }
            storage.close()

        self.assertIn("capture_wall_clock_duration_seconds", capture_columns)
        self.assertIn("capture_active_packet_observation_duration_seconds", capture_columns)
        self.assertIn("source_ip", flow_columns)
        self.assertIn("inbound_bytes", flow_columns)
        self.assertIn("outbound_bytes", flow_columns)

    def test_sqlite_and_csv_export(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            storage = NyxStorage(directory / "test.db")
            capture_id = storage.start_capture(datetime.now().isoformat())
            storage.finish_capture(capture_id, {
                "capture_end": datetime.now().isoformat(),
                "total_packets": 1,
                "total_bytes": 100,
                "active_flows": 0,
                "completed_flows": 1,
                "capture_wall_clock_duration_seconds": 5,
                "capture_active_packet_observation_duration_seconds": 2,
                "whole_capture_packet_rate_per_second": 0.2,
                "capture_active_observation_packet_rate_per_second": 0.5,
            })
            now = datetime.now()
            storage.save_flow(capture_id, {
                "flow_id": 1,
                "protocol": "UDP",
                "endpoint_1": ("10.0.0.1", 1234),
                "endpoint_2": ("8.8.8.8", 443),
                "first_seen": now,
                "last_seen": now,
                "packets": 2,
                "bytes": 200,
                "payload_bytes": 40,
                "src_ip": "10.0.0.1",
                "src_port": 1234,
                "dst_ip": "8.8.8.8",
                "dst_port": 443,
                "status": "capture-ended",
            }, {
                "inbound_bytes": 80,
                "outbound_bytes": 120,
                "active_packet_observation_duration_seconds": 1,
            })
            saved_flow = storage.connection.execute(
                "SELECT * FROM flows WHERE flow_id=1"
            ).fetchone()
            saved_capture = storage.connection.execute(
                "SELECT * FROM captures WHERE capture_id=?",
                (capture_id,),
            ).fetchone()
            self.assertEqual(saved_flow["inbound_bytes"], 80)
            self.assertEqual(saved_flow["outbound_bytes"], 120)
            self.assertEqual(saved_flow["source_ip"], "10.0.0.1")
            self.assertEqual(
                saved_flow["active_packet_observation_duration_seconds"], 1
            )
            self.assertEqual(
                saved_capture["capture_wall_clock_duration_seconds"], 5
            )
            storage.close()
            csv_path = directory / "flows.csv"
            export_flow_features_csv(csv_path, [{"flow_id": 1, "packet_count": 1}])
            self.assertTrue(csv_path.exists())


if __name__ == "__main__":
    unittest.main()
