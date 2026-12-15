import argparse
import json
import logging
import threading
import time
from collections import Counter, deque
from datetime import datetime
from pathlib import Path
from queue import Empty, Full, Queue

from scapy.all import AsyncSniffer, PcapReader, PcapWriter, sniff
from scapy.error import Scapy_Exception

from analysis.evidence_correlator import EvidenceCorrelator
from analysis.device_intelligence import DeviceIntelligenceTracker
from analysis.flow_feature_extractor import FlowFeatureExtractor
from analysis.flow_tracker import FlowTracker
from analysis.network_context import (
    classify_traffic_direction,
    get_local_ip_addresses,
    get_local_networks,
)
from analysis.packet_parser import analyze_packet
from analysis.protocol_stats import TrafficStats
from analysis.service_identifier import identify_service
from analysis.storage import NyxStorage, export_alerts_csv, export_flow_features_csv, export_json
from analysis.scenario_b_classifier import ScenarioBTrafficClassifier
from analysis.traffic_characteristics import TrafficCharacteristics
from analysis.traffic_classifier import TrafficClassifier
from analysis.traffic_pattern_analyzer import TrafficPatternAnalyzer


logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
LOGGER = logging.getLogger("nyx")
UNKNOWN_COMMUNICATION_TYPE = "Unknown / Insufficient evidence"
MAX_LIVE_PCAP_BYTES = 500 * 1024 * 1024
DEFAULT_PACKET_QUEUE_CAPACITY = 4096
CAPTURE_STOP_TIMEOUT_SECONDS = 10


def build_final_flow_predictions(
    completed_flows,
    flow_features,
    classifier,
    correlator,
    flow_context_by_id,
):
    final_predictions = []
    for flow in completed_flows:
        flow_id = flow["flow_id"]
        features = flow_features.get(flow_id, {})
        context = flow_context_by_id.get(flow_id, {})
        flow_details = {
            "flow_id": flow_id,
            "prediction_stage": "final_completed_flow",
            "is_final_flow_prediction": True,
            "flow_completion_status": flow["status"],
            "completed_at": flow["completed_at"],
            "protocol": flow["protocol"],
            "source": (flow["src_ip"], flow["src_port"]),
            "destination": (flow["dst_ip"], flow["dst_port"]),
            "canonical_endpoint_1": flow["endpoint_1"],
            "canonical_endpoint_2": flow["endpoint_2"],
            "source_ip": flow["src_ip"],
            "source_port": flow["src_port"],
            "destination_ip": flow["dst_ip"],
            "destination_port": flow["dst_port"],
            "first_packet_timestamp": features.get("first_packet_timestamp"),
            "last_packet_timestamp": features.get("last_packet_timestamp"),
            "supporting_features": features,
            "traffic_direction": context.get("direction"),
            "identified_service": context.get("service"),
            "related_alerts": context.get("alerts", []),
        }

        if not features or not features.get("feature_snapshot_complete", False):
            flow_details.update({
                "prediction_status": "unavailable",
                "prediction_error": {
                    "stage": "final_feature_snapshot",
                    "message": "Final flow features are incomplete or unavailable.",
                },
                "predicted_communication_type": None,
                "confidence": None,
                "confidence_category": None,
                "insufficient_evidence": None,
            })
            final_predictions.append(flow_details)
            continue

        try:
            prediction = classifier.predict(features)
            required_fields = (
                "communication_type",
                "confidence",
                "confidence_category",
                "insufficient_evidence",
                "model_available",
                "limitations",
            )
            if not isinstance(prediction, dict) or any(
                name not in prediction for name in required_fields
            ):
                raise ValueError("Classifier returned an incomplete prediction.")
        except Exception as exc:
            LOGGER.exception("Final prediction failed for flow=%s", flow_id)
            flow_details.update({
                "prediction_status": "error",
                "prediction_error": {
                    "stage": "final_classifier",
                    "type": type(exc).__name__,
                    "message": str(exc),
                },
                "predicted_communication_type": None,
                "confidence": None,
                "confidence_category": None,
                "insufficient_evidence": None,
            })
            final_predictions.append(flow_details)
            continue

        try:
            result = correlator.correlate(
                flow,
                features,
                context.get("service"),
                prediction,
                context.get("direction", "Unknown"),
                context.get("alerts", []),
            )
        except Exception as exc:
            LOGGER.exception("Final intelligence creation failed for flow=%s", flow_id)
            flow_details.update({
                "prediction_status": "error",
                "prediction_error": {
                    "stage": "final_intelligence_creation",
                    "type": type(exc).__name__,
                    "message": str(exc),
                },
                "predicted_communication_type": None,
                "confidence": None,
                "confidence_category": None,
                "insufficient_evidence": None,
            })
            final_predictions.append(flow_details)
            continue

        result.update(flow_details)
        result["prediction_status"] = "success"
        result["probabilities"] = prediction.get(
            "probabilities", prediction.get("class_probabilities", {})
        )
        final_predictions.append(result)
    return final_predictions


def prediction_distribution(predictions):
    distribution = Counter()
    for row in predictions:
        if row.get("prediction_status") in ("error", "unavailable"):
            continue
        label = row.get("predicted_communication_type")
        if label is not None:
            distribution[label] += 1
    return dict(distribution)


def build_parser():
    parser = argparse.ArgumentParser(description="NYX network traffic backend")
    parser.add_argument("--interface", help="Capture interface name")
    parser.add_argument("--duration", type=int, default=0, help="Capture duration in seconds (0 = until interrupted)")
    parser.add_argument("--timeout", type=int, default=60, help="Idle flow timeout in seconds")
    parser.add_argument("--model", default="models/traffic_classifier.joblib", help="Trained model path")
    parser.add_argument(
        "--iscx-model",
        help="Opt in to the saved ISCXFlowMeter Scenario B 15-feature model",
    )
    parser.add_argument("--database", default="nyx.db", help="SQLite database path")
    parser.add_argument("--export-dir", default="exports", help="JSON and CSV export directory")
    parser.add_argument("--pcap-path", help="Write original captured packets to this PCAP file")
    parser.add_argument("--pcap-input-path", help=argparse.SUPPRESS)
    return parser


def run_capture(
    args, *, stop_event=None, update_callback=None, started_callback=None,
    capture_finished_callback=None,
):
    capture_queue_capacity = getattr(
        args, "capture_queue_capacity", DEFAULT_PACKET_QUEUE_CAPACITY
    )
    if (
        not isinstance(capture_queue_capacity, int)
        or isinstance(capture_queue_capacity, bool)
        or capture_queue_capacity < 1
    ):
        raise ValueError("capture_queue_capacity must be a positive integer.")

    local_ips = get_local_ip_addresses()
    local_networks = get_local_networks()
    tracker = FlowTracker(timeout=args.timeout)
    stats = TrafficStats()
    characteristics = TrafficCharacteristics()
    pattern_analyzer = TrafficPatternAnalyzer(flow_timeout=args.timeout)
    feature_extractor = FlowFeatureExtractor()
    correlator = EvidenceCorrelator()
    if args.iscx_model:
        classifier = ScenarioBTrafficClassifier(args.iscx_model)
    else:
        classifier = TrafficClassifier(model_path=args.model)
        classifier.load(args.model)
    pcap_input_path = getattr(args, "pcap_input_path", None)
    batch_predictor = (
        getattr(classifier, "predict_many", None) if pcap_input_path else None
    )
    use_offline_prediction_batches = callable(batch_predictor)
    storage = NyxStorage(args.database)
    capture_start = datetime.now()
    capture_id = storage.start_capture(capture_start.isoformat())
    device_tracker = DeviceIntelligenceTracker(capture_id, local_networks)

    feature_rows = []
    intelligence_rows = []
    prediction_outcomes = []
    pending_offline_predictions = []
    flow_context_by_id = {}
    feature_extraction_errors_by_flow = set()
    alerts_rows = []
    packet_accounting = {
        "packets_captured": 0,
        "packets_processed": 0,
        "packets_with_final_outcome": 0,
        "packets_parsed": 0,
        "packets_dequeued_for_processing": 0,
        "packets_added_to_tracked_flows": 0,
        "prediction_attempts": 0,
        "classifier_invocations": 0,
        "successful_predictions": 0,
        "skipped_predictions": Counter(),
        "prediction_errors": 0,
        "prediction_errors_by_stage": Counter(),
        "packet_processing_errors": 0,
        "packet_processing_errors_by_stage": Counter(),
    }
    capture_accounting = {
        "packets_delivered_to_capture_callback": 0,
        "packets_enqueued": 0,
        "queue_overflow_drops": 0,
        "packets_rejected_after_capture_stop": 0,
        "packets_remaining_at_shutdown": 0,
        "current_queue_depth": 0,
        "max_queue_depth": 0,
        "capture_queue_capacity": capture_queue_capacity if stop_event else 0,
        "capture_queue_enabled": bool(stop_event),
        "capture_producer_stopped": True,
        "driver_drop_count": None,
        "driver_drop_statistics_available": False,
        "_queue_processing_delay_seconds_total": 0.0,
        "max_queue_processing_delay_seconds": 0.0,
        "_packet_processing_duration_seconds_total": 0.0,
        "max_packet_processing_duration_seconds": 0.0,
    }
    capture_metrics_lock = threading.Lock()
    capture_timing = {
        "capture_started_monotonic": None,
        "capture_finished_monotonic": None,
        "processing_started_monotonic": None,
        "processing_finished_monotonic": None,
    }
    packet_queue = None
    accepting_packets = threading.Event()
    service_event_counts = Counter()
    event_counts = Counter()
    last_live_update = 0.0
    pending_live_packets = deque(maxlen=250)
    capture_error = None
    pcap_path = getattr(args, "pcap_path", None)
    pcap_writer = None
    pcap_error = None
    pcap_packets_written = 0
    pcap_bytes_written = 24
    if pcap_path:
        try:
            pcap_file = Path(pcap_path)
            pcap_file.parent.mkdir(parents=True, exist_ok=True)
            pcap_writer = PcapWriter(str(pcap_file), append=False, sync=True)
        except (OSError, ValueError) as exc:
            pcap_error = f"{type(exc).__name__}: {exc}"
            LOGGER.error("PCAP recording could not start: %s", exc)

    def capture_accounting_snapshot():
        with capture_metrics_lock:
            snapshot = {
                key: value
                for key, value in capture_accounting.items()
                if not key.startswith("_")
            }
            if packet_queue is not None:
                snapshot["current_queue_depth"] = packet_queue.qsize()
            capture_started = capture_timing["capture_started_monotonic"]
            capture_finished = capture_timing["capture_finished_monotonic"]
            processing_started = capture_timing["processing_started_monotonic"]
            processing_finished = capture_timing["processing_finished_monotonic"]
            now = time.monotonic()
            if capture_started is None:
                capture_duration = 0.0
            else:
                capture_duration = max(
                    0.0,
                    (capture_finished or now) - capture_started,
                )
            if processing_started is None:
                processing_wall_duration = 0.0
            else:
                processing_wall_duration = max(
                    0.0,
                    (processing_finished or now) - processing_started,
                )
            capture_snapshot = dict(snapshot)
            capture_snapshot["capture_duration_seconds"] = capture_duration
            capture_snapshot["processing_wall_duration_seconds"] = (
                processing_wall_duration
            )
            capture_snapshot["queue_processing_delay_seconds_total"] = (
                capture_accounting["_queue_processing_delay_seconds_total"]
            )
            dequeued = packet_accounting["packets_dequeued_for_processing"]
            capture_snapshot["average_queue_processing_delay_seconds"] = (
                capture_accounting["_queue_processing_delay_seconds_total"]
                / dequeued if dequeued else 0.0
            )
            capture_snapshot["packet_processing_duration_seconds_total"] = (
                capture_accounting[
                    "_packet_processing_duration_seconds_total"
                ]
            )
            processed = packet_accounting["packets_processed"]
            capture_snapshot["average_packet_processing_duration_seconds"] = (
                capture_accounting[
                    "_packet_processing_duration_seconds_total"
                ] / processed if processed else 0.0
            )
            capture_snapshot["packets_processed_per_second"] = (
                processed / processing_wall_duration
                if processing_wall_duration > 0 else 0.0
            )
            capture_snapshot["processing_errors"] = (
                packet_accounting["packet_processing_errors"]
                + packet_accounting["prediction_errors"]
            )
            return capture_snapshot

    def publish_update(data=None, flow=None, features=None, prediction=None,
                       packet_alerts=None, force=False):
        nonlocal last_live_update
        if update_callback is None:
            return

        live_packet = None
        if data:
            live_packet = {
                name: data.get(name)
                for name in (
                    "packet_number", "timestamp", "protocol", "src_ip",
                    "dst_ip", "src_port", "dst_port", "src_mac", "dst_mac",
                    "size",
                )
                if data.get(name) is not None
            }
            if live_packet:
                pending_live_packets.append(live_packet)

        now = time.monotonic()
        if not force and now - last_live_update < 0.25:
            return
        last_live_update = now

        live_flow = None
        if flow:
            live_flow = {
                "flow_id": flow["flow_id"],
                "protocol": flow["protocol"],
                "source": [flow["src_ip"], flow["src_port"]],
                "destination": [flow["dst_ip"], flow["dst_port"]],
                "canonical_endpoint_1": list(flow["endpoint_1"]),
                "canonical_endpoint_2": list(flow["endpoint_2"]),
                "packet_count": flow["packets"],
                "total_bytes": flow["bytes"],
                "inbound_bytes": flow["inbound_bytes"],
                "outbound_bytes": flow["outbound_bytes"],
                "first_packet_timestamp": flow["first_seen"].isoformat(),
                "last_packet_timestamp": flow["last_seen"].isoformat(),
                "duration_seconds": (
                    features.get("duration_seconds") if features else 0
                ),
                "active_packet_observation_duration_seconds": (
                    features.get("active_packet_observation_duration_seconds")
                    if features else 0
                ),
                "status": flow["status"],
            }

        accounting = {
            key: value
            for key, value in packet_accounting.items()
            if key not in (
                "skipped_predictions",
                "prediction_errors_by_stage",
                "packet_processing_errors_by_stage",
            )
        }
        accounting.update({
            "skipped_predictions": dict(packet_accounting["skipped_predictions"]),
            "prediction_errors_by_stage": dict(
                packet_accounting["prediction_errors_by_stage"]
            ),
            "packet_processing_errors_by_stage": dict(
                packet_accounting["packet_processing_errors_by_stage"]
            ),
        })
        accounting.update(capture_accounting_snapshot())
        live_characteristics = characteristics.get_summary(
            capture_start, datetime.now()
        )
        live_packets = list(pending_live_packets)
        pending_live_packets.clear()
        snapshot = {
            "packet": live_packet,
            "packets": live_packets,
            "flow": live_flow,
            "prediction_event": prediction,
            "alerts": packet_alerts or [],
            "device_intelligence": {
                "devices": device_tracker.get_changed_profiles(),
            },
            "latest_outcome": (
                prediction_outcomes[-1] if prediction_outcomes else None
            ),
            "summary": {
                "capture_start": capture_start.isoformat(),
                "elapsed_seconds": max(
                    0.0, (datetime.now() - capture_start).total_seconds()
                ),
                "capture_wall_clock_duration_seconds": live_characteristics[
                    "capture_wall_clock_duration_seconds"
                ],
                "capture_active_packet_observation_duration_seconds":
                    live_characteristics[
                        "capture_active_packet_observation_duration_seconds"
                    ],
                "whole_capture_packet_rate_per_second": live_characteristics[
                    "whole_capture_packet_rate_per_second"
                ],
                "capture_active_observation_packet_rate_per_second":
                    live_characteristics[
                        "capture_active_observation_packet_rate_per_second"
                    ],
                "total_packets": stats.total_packets,
                "total_bytes": stats.total_bytes,
                "protocol_distribution": dict(stats.protocols),
                "service_distribution": dict(service_event_counts),
                "prediction_event_distribution": dict(event_counts),
                "active_flows": len(tracker.get_active_flows()),
                "completed_flows": len(tracker.get_completed_flows()),
                "packet_accounting": accounting,
                "traffic_characteristics": live_characteristics,
            },
        }
        try:
            update_callback(snapshot)
        except Exception:
            LOGGER.exception("Live capture update callback failed")

    def record_outcome(capture_packet_index, packet_number, flow_id, outcome, **details):
        record = {
            "capture_packet_index": capture_packet_index,
            "packet_number": packet_number,
            "flow_id": flow_id,
            "outcome": outcome,
        }
        record.update(details)
        prediction_outcomes.append(record)
        return record

    def finish_prediction_outcome(item, outcome, **details):
        outcome_record = item.get("outcome_record")
        if outcome_record is None:
            return record_outcome(
                item["capture_packet_index"],
                item["packet_number"],
                item["flow"]["flow_id"],
                outcome,
                **details,
            )
        outcome_record["outcome"] = outcome
        outcome_record.update(details)
        return outcome_record

    def apply_prediction(item, prediction):
        stage = "intelligence_correlation"
        try:
            intelligence = correlator.correlate(
                item["flow"],
                item["features"],
                item["service"],
                prediction,
                item["direction"],
                item["packet_alerts"],
            )
            intelligence["prediction_status"] = "success"
            device_tracker.record_prediction(
                item["data"],
                item["flow"]["flow_id"],
                intelligence,
            )
            stage = "classification_storage"
            storage.save_classification(intelligence)
            intelligence_rows.append(intelligence)
            event_counts[prediction["communication_type"]] += 1
            service_event_counts[item["service"]["service"]] += 1
            packet_accounting["successful_predictions"] += 1
            finish_prediction_outcome(
                item,
                "predicted",
                predicted_communication_type=prediction["communication_type"],
                confidence=prediction["confidence"],
                insufficient_evidence=prediction.get("insufficient_evidence", False),
            )
            LOGGER.info(
                "flow=%s service=%s prediction=%s confidence=%.3f",
                item["flow"]["flow_id"],
                item["service"]["service"],
                prediction["communication_type"],
                prediction["confidence"],
            )
        except Exception as exc:
            packet_accounting["prediction_errors"] += 1
            packet_accounting["prediction_errors_by_stage"][stage] += 1
            LOGGER.exception(
                "Packet processing failed at stage=%s packet=%s flow=%s",
                stage,
                item["packet_number"],
                item["flow"]["flow_id"],
            )
            finish_prediction_outcome(
                item,
                "error",
                stage=stage,
                classifier_invoked=True,
                error_type=type(exc).__name__,
                error_message=str(exc),
            )

    def flush_offline_predictions(account_as_processing=False):
        if not pending_offline_predictions:
            return

        batch_started = time.monotonic()
        try:
            predictions = batch_predictor([
                item["features"] for item in pending_offline_predictions
            ])
            if len(predictions) != len(pending_offline_predictions):
                raise ValueError(
                    "Batch classifier returned an unexpected number of predictions."
                )
        except Exception as exc:
            LOGGER.exception("Offline packet batch classification failed")
            for item in pending_offline_predictions:
                packet_accounting["prediction_errors"] += 1
                packet_accounting["prediction_errors_by_stage"]["classifier"] += 1
                finish_prediction_outcome(
                    item,
                    "error",
                    stage="classifier",
                    classifier_invoked=True,
                    error_type=type(exc).__name__,
                    error_message=str(exc),
                )
        else:
            for item, prediction in zip(pending_offline_predictions, predictions):
                apply_prediction(item, prediction)

        batch_duration = max(0.0, time.monotonic() - batch_started)
        if account_as_processing:
            with capture_metrics_lock:
                capture_accounting[
                    "_packet_processing_duration_seconds_total"
                ] += batch_duration
                capture_accounting["max_packet_processing_duration_seconds"] = max(
                    capture_accounting["max_packet_processing_duration_seconds"],
                    batch_duration / len(pending_offline_predictions),
                )
                capture_timing["processing_finished_monotonic"] = time.monotonic()
        pending_offline_predictions.clear()

    def packet_callback(packet, capture_packet_index):
        nonlocal pcap_writer, pcap_error, pcap_packets_written, pcap_bytes_written
        if pcap_writer is not None:
            try:
                packet_size = len(bytes(packet)) + 16
                if pcap_bytes_written + packet_size > MAX_LIVE_PCAP_BYTES:
                    pcap_error = (
                        f"PCAP recording stopped at the "
                        f"{MAX_LIVE_PCAP_BYTES // (1024 * 1024)} MiB recording limit."
                    )
                    pcap_writer.close()
                    pcap_writer = None
                else:
                    pcap_writer.write(packet)
                    pcap_packets_written += 1
                    pcap_bytes_written += packet_size
            except Exception as exc:
                pcap_error = f"{type(exc).__name__}: {exc}"
                LOGGER.exception("PCAP write failed; analysis will continue")
                try:
                    pcap_writer.close()
                except Exception:
                    LOGGER.exception("Failed to close PCAP writer after a write error")
                pcap_writer = None
        packet_number = None
        flow_id = None
        flow = None
        tracked = False
        classifier_invoked = False
        data = None
        features = None
        intelligence = None
        packet_alerts = []

        try:
            stage = "packet_parsing"
            data = analyze_packet(packet)
            data["packet_number"] = capture_packet_index
        except Exception as exc:
            packet_accounting["skipped_predictions"]["packet_parse_error"] += 1
            LOGGER.warning("Packet parsing failed: %s", exc)
            record_outcome(
                capture_packet_index,
                packet_number,
                flow_id,
                "skipped",
                reason="packet_parse_error",
            )
            publish_update(force=True)
            return

        packet_accounting["packets_parsed"] += 1
        packet_number = data.get("packet_number")
        try:
            stage = "packet_statistics"
            stats.update(data)
            stage = "direction_classification"
            direction = classify_traffic_direction(data, local_ips)
            stage = "traffic_characteristics"
            characteristics.update(data, direction)
            stage = "service_identification"
            service = identify_service(data)
            stage = "pattern_analysis"
            packet_alerts = pattern_analyzer.analyze(data, direction)
            device_tracker.observe_packet(
                data,
                service=service,
                alerts=packet_alerts,
            )
            for alert in packet_alerts:
                alerts_rows.append(alert)
                stage = "alert_storage"
                storage.save_alert(alert)

            stage = "flow_tracking"
            flow = tracker.update_flow(data, direction)
            if flow is None:
                reason = (
                    "unsupported_protocol"
                    if data.get("protocol") not in ("TCP", "UDP")
                    else "missing_flow_endpoints"
                )
                packet_accounting["skipped_predictions"][reason] += 1
                record_outcome(
                    capture_packet_index,
                    packet_number,
                    flow_id,
                    "skipped",
                    reason=reason,
                )
                publish_update(data, packet_alerts=packet_alerts)
                return

            device_tracker.record_flow(data, flow)
            tracked = True
            flow_id = flow["flow_id"]
            packet_accounting["packets_added_to_tracked_flows"] += 1
            flow_context_by_id[flow_id] = {
                "service": service,
                "direction": direction,
                "alerts": list(packet_alerts),
            }
            packet_accounting["prediction_attempts"] += 1

            stage = "feature_extraction"
            features = feature_extractor.update(flow, data, direction)
            if features is None:
                raise ValueError("Flow feature extraction returned no features.")

            if use_offline_prediction_batches:
                packet_accounting["classifier_invocations"] += 1
                pending_offline_predictions.append({
                    "capture_packet_index": capture_packet_index,
                    "packet_number": packet_number,
                    "flow": dict(flow),
                    "features": dict(features),
                    "data": data,
                    "service": service,
                    "direction": direction,
                    "packet_alerts": list(packet_alerts),
                    "outcome_record": record_outcome(
                        capture_packet_index,
                        packet_number,
                        flow_id,
                        "pending",
                        classifier_invoked=True,
                    ),
                })
                if len(pending_offline_predictions) >= 512:
                    flush_offline_predictions()
                publish_update(data, flow, features, packet_alerts=packet_alerts)
                return

            stage = "classifier"
            packet_accounting["classifier_invocations"] += 1
            classifier_invoked = True
            prediction = classifier.predict(features)
            apply_prediction(
                {
                    "capture_packet_index": capture_packet_index,
                    "packet_number": packet_number,
                    "flow": flow,
                    "features": features,
                    "data": data,
                    "service": service,
                    "direction": direction,
                    "packet_alerts": list(packet_alerts),
                },
                prediction,
            )
        except Exception as exc:
            if tracked:
                packet_accounting["prediction_errors"] += 1
                packet_accounting["prediction_errors_by_stage"][stage] += 1
                if stage == "feature_extraction":
                    feature_extraction_errors_by_flow.add(flow_id)
            else:
                packet_accounting["packet_processing_errors"] += 1
                packet_accounting["packet_processing_errors_by_stage"][stage] += 1
            LOGGER.exception(
                "Packet processing failed at stage=%s packet=%s flow=%s",
                stage, packet_number, flow_id,
            )
            record_outcome(
                capture_packet_index,
                packet_number,
                flow_id,
                "error",
                stage=stage,
                classifier_invoked=classifier_invoked,
                error_type=type(exc).__name__,
                error_message=str(exc),
            )
        publish_update(
            data, flow, features, intelligence, packet_alerts
        )

    def process_packet(packet, enqueued_at=None):
        packet_accounting["packets_captured"] += 1
        capture_packet_index = packet_accounting["packets_captured"]
        process_started = time.monotonic()
        with capture_metrics_lock:
            if capture_timing["processing_started_monotonic"] is None:
                capture_timing["processing_started_monotonic"] = process_started
            capture_timing["processing_finished_monotonic"] = process_started
            if enqueued_at is not None:
                queue_delay = max(0.0, process_started - enqueued_at)
                capture_accounting[
                    "_queue_processing_delay_seconds_total"
                ] += queue_delay
                capture_accounting["max_queue_processing_delay_seconds"] = max(
                    capture_accounting["max_queue_processing_delay_seconds"],
                    queue_delay,
                )

        outcome_count_before = len(prediction_outcomes)
        try:
            packet_callback(packet, capture_packet_index)
        except Exception as exc:
            LOGGER.exception(
                "Unexpected packet callback failure for packet=%s",
                capture_packet_index,
            )
            if len(prediction_outcomes) == outcome_count_before:
                packet_accounting["packet_processing_errors"] += 1
                packet_accounting["packet_processing_errors_by_stage"][
                    "packet_callback"
                ] += 1
                record_outcome(
                    capture_packet_index,
                    None,
                    None,
                    "error",
                    stage="packet_callback",
                    error_type=type(exc).__name__,
                    error_message=str(exc),
                )

        if len(prediction_outcomes) == outcome_count_before:
            packet_accounting["packet_processing_errors"] += 1
            packet_accounting["packet_processing_errors_by_stage"][
                "missing_outcome"
            ] += 1
            record_outcome(
                capture_packet_index,
                None,
                None,
                "error",
                stage="missing_outcome",
                error_message="Packet processing returned without an outcome.",
            )

        packet_accounting["packets_processed"] += 1
        packet_accounting["packets_with_final_outcome"] += 1
        process_finished = time.monotonic()
        process_duration = max(0.0, process_finished - process_started)
        with capture_metrics_lock:
            capture_timing["processing_finished_monotonic"] = process_finished
            capture_accounting[
                "_packet_processing_duration_seconds_total"
            ] += process_duration
            capture_accounting["max_packet_processing_duration_seconds"] = max(
                capture_accounting["max_packet_processing_duration_seconds"],
                process_duration,
            )

    def mark_capture_started():
        with capture_metrics_lock:
            if capture_timing["capture_started_monotonic"] is None:
                capture_timing["capture_started_monotonic"] = time.monotonic()
        if started_callback is not None:
            started_callback()

    def mark_capture_finished(producer_is_stopped=True):
        with capture_metrics_lock:
            if capture_timing["capture_finished_monotonic"] is None:
                capture_timing["capture_finished_monotonic"] = time.monotonic()
            capture_accounting["capture_producer_stopped"] = producer_is_stopped

    capture_finished_notified = False
    capture_finished_notification_lock = threading.Lock()

    def notify_capture_finished():
        nonlocal capture_finished_notified
        if capture_finished_callback is None:
            return
        with capture_finished_notification_lock:
            if capture_finished_notified:
                return
            capture_finished_notified = True
        capture_finished_callback()

    def direct_capture_callback(packet):
        with capture_metrics_lock:
            capture_accounting[
                "packets_delivered_to_capture_callback"
            ] += 1
        process_packet(packet)

    def enqueue_capture_callback(packet):
        with capture_metrics_lock:
            capture_accounting[
                "packets_delivered_to_capture_callback"
            ] += 1
            if not accepting_packets.is_set():
                capture_accounting[
                    "packets_rejected_after_capture_stop"
                ] += 1
                return
            try:
                packet_queue.put_nowait((packet, time.monotonic()))
            except Full:
                capture_accounting["queue_overflow_drops"] += 1
                return
            capture_accounting["packets_enqueued"] += 1
            queue_depth = packet_queue.qsize()
            capture_accounting["current_queue_depth"] = queue_depth
            capture_accounting["max_queue_depth"] = max(
                capture_accounting["max_queue_depth"],
                queue_depth,
            )

    LOGGER.info("Starting NYX capture; press Ctrl+C to stop")
    try:
        if pcap_input_path:
            mark_capture_started()
            with PcapReader(str(pcap_input_path)) as reader:
                for packet in reader:
                    direct_capture_callback(packet)
            flush_offline_predictions(account_as_processing=True)
            mark_capture_finished()
        elif stop_event is not None:
            packet_queue = Queue(maxsize=capture_queue_capacity)
            sniffer_ready = threading.Event()
            watcher_finished = threading.Event()
            stop_errors = []
            producer_finished = False
            stop_deadline = None
            sniffer_stop_requested = False
            accepting_packets.set()
            capture_accounting["capture_queue_enabled"] = True
            capture_accounting["capture_producer_stopped"] = False

            def sniffer_started():
                sniffer_ready.set()
                mark_capture_started()

            sniffer = AsyncSniffer(
                prn=enqueue_capture_callback,
                store=False,
                iface=args.interface,
                timeout=args.duration if args.duration > 0 else None,
                started_callback=sniffer_started,
            )
            watcher_thread = None
            try:
                sniffer.start()

                def stop_when_requested():
                    nonlocal sniffer_stop_requested
                    while not watcher_finished.wait(0.02):
                        if not sniffer_ready.is_set():
                            continue
                        sniffer_thread = sniffer.thread
                        if (
                            sniffer_thread is not None
                            and not sniffer_thread.is_alive()
                        ):
                            with capture_metrics_lock:
                                accepting_packets.clear()
                            mark_capture_finished()
                            notify_capture_finished()
                            return
                        if not stop_event.is_set():
                            continue
                        # Scapy invokes started_callback before setting continue_sniff.
                        if not getattr(sniffer, "continue_sniff", False):
                            continue
                        with capture_metrics_lock:
                            accepting_packets.clear()
                        if sniffer_stop_requested:
                            continue
                        sniffer_stop_requested = True
                        if not sniffer.running:
                            continue
                        try:
                            sniffer.stop(join=False)
                        except Scapy_Exception as exc:
                            if "Not running" not in str(exc):
                                stop_errors.append(exc)
                        except Exception as exc:
                            stop_errors.append(exc)

                watcher_thread = threading.Thread(
                    target=stop_when_requested,
                    name="nyx-capture-stop-watcher",
                    daemon=True,
                )
                watcher_thread.start()
                while True:
                    now = time.monotonic()
                    if stop_event.is_set() and stop_deadline is None:
                        stop_deadline = now + CAPTURE_STOP_TIMEOUT_SECONDS

                    sniffer_thread = sniffer.thread
                    if (
                        not producer_finished
                        and sniffer_thread is not None
                        and not sniffer_thread.is_alive()
                    ):
                        with capture_metrics_lock:
                            accepting_packets.clear()
                        sniffer_thread.join()
                        producer_finished = True
                        mark_capture_finished()
                        notify_capture_finished()

                    if (
                        not producer_finished
                        and stop_deadline is not None
                        and now >= stop_deadline
                    ):
                        with capture_metrics_lock:
                            accepting_packets.clear()
                        capture_error = {
                            "type": "CaptureShutdownTimeout",
                            "message": (
                                "The capture producer did not stop within "
                                f"{CAPTURE_STOP_TIMEOUT_SECONDS} seconds."
                            ),
                        }
                        producer_finished = True
                        mark_capture_finished(producer_is_stopped=False)
                        notify_capture_finished()

                    if producer_finished and packet_queue.empty():
                        break

                    try:
                        packet, enqueued_at = packet_queue.get(timeout=0.05)
                    except Empty:
                        continue

                    packet_accounting["packets_dequeued_for_processing"] += 1
                    with capture_metrics_lock:
                        capture_accounting["current_queue_depth"] = (
                            packet_queue.qsize()
                        )
                    process_packet(packet, enqueued_at)

                if stop_errors and capture_error is None:
                    capture_error = {
                        "type": type(stop_errors[0]).__name__,
                        "message": str(stop_errors[0]),
                    }
                publish_update(force=True)
            finally:
                watcher_finished.set()
                with capture_metrics_lock:
                    accepting_packets.clear()
                if watcher_thread is not None:
                    watcher_thread.join(timeout=1)
                if (
                    sniffer.thread is not None
                    and sniffer.thread.is_alive()
                ):
                    try:
                        if sniffer.running:
                            sniffer.stop(join=False)
                    except Scapy_Exception:
                        LOGGER.debug("Capture sniffer had already stopped")
                    sniffer.thread.join(timeout=0.25)
                sniffer_thread = sniffer.thread
                producer_is_stopped = (
                    sniffer_thread is None or not sniffer_thread.is_alive()
                )
                if capture_timing["capture_finished_monotonic"] is None:
                    mark_capture_finished(
                        producer_is_stopped=producer_is_stopped
                    )
                while True:
                    try:
                        packet, enqueued_at = packet_queue.get_nowait()
                    except Empty:
                        break
                    packet_accounting["packets_dequeued_for_processing"] += 1
                    with capture_metrics_lock:
                        capture_accounting["current_queue_depth"] = (
                            packet_queue.qsize()
                        )
                    process_packet(packet, enqueued_at)
        elif args.duration > 0:
            mark_capture_started()
            try:
                sniff(
                    prn=direct_capture_callback,
                    store=False,
                    iface=args.interface,
                    timeout=args.duration,
                )
            finally:
                mark_capture_finished()
        else:
            mark_capture_started()
            try:
                sniff(prn=direct_capture_callback, store=False, iface=args.interface)
            finally:
                mark_capture_finished()
    except KeyboardInterrupt:
        LOGGER.info("Capture interrupted")
    except PermissionError as exc:
        capture_error = {"type": type(exc).__name__, "message": str(exc)}
        LOGGER.error("Insufficient permissions. Run from an elevated shell.")
    except OSError as exc:
        capture_error = {"type": type(exc).__name__, "message": str(exc)}
        LOGGER.error("Capture failed. Check Npcap and the interface: %s", exc)
    except Exception as exc:
        capture_error = {"type": type(exc).__name__, "message": str(exc)}
        LOGGER.exception("Capture failed")
    finally:
        flush_offline_predictions(account_as_processing=True)
        if pcap_writer is not None:
            try:
                pcap_writer.close()
            except Exception as exc:
                pcap_error = f"{type(exc).__name__}: {exc}"
                LOGGER.exception("Failed to finalize PCAP output")
            pcap_writer = None
        notify_capture_finished()
        for flow in tracker.get_active_flows() + tracker.get_completed_flows():
            device_tracker.set_flow_status(flow["flow_id"], flow["status"])
        tracker.finalize_all()
        capture_end = datetime.now()
        pattern_analyzer.cleanup(capture_end.timestamp())

        completed_flows = tracker.get_completed_flows()
        final_features_by_flow = {}
        for flow in completed_flows:
            try:
                features = feature_extractor.get_features(flow["flow_id"])
            except Exception as exc:
                LOGGER.exception(
                    "Final feature extraction failed for flow=%s", flow["flow_id"]
                )
                features = {}
                feature_extraction_errors_by_flow.add(flow["flow_id"])
                features["feature_extraction_error"] = {
                    "type": type(exc).__name__,
                    "message": str(exc),
                }
            if features is None:
                features = {}
            observation_count = features.get("observation_count", 0)
            feature_snapshot_complete = (
                flow["flow_id"] not in feature_extraction_errors_by_flow
                and observation_count == flow["packets"]
            )
            features.update({
                "first_packet_timestamp": flow["first_seen"].isoformat(),
                "last_packet_timestamp": flow["last_seen"].isoformat(),
                "packet_count": flow["packets"],
                "total_bytes": flow["bytes"],
                "inbound_bytes": flow["inbound_bytes"],
                "outbound_bytes": flow["outbound_bytes"],
                "protocol": flow["protocol"],
                "source_ip": flow["src_ip"],
                "source_port": flow["src_port"],
                "destination_ip": flow["dst_ip"],
                "destination_port": flow["dst_port"],
                "feature_snapshot_complete": feature_snapshot_complete,
            })
            if not feature_snapshot_complete and "feature_snapshot_issue" not in features:
                features["feature_snapshot_issue"] = (
                    "Feature observation count does not match tracked packet count."
                )
            final_features_by_flow[flow["flow_id"]] = features
            feature_rows.append(features)
            storage.save_flow(capture_id, flow, features)

        final_flow_predictions = build_final_flow_predictions(
            completed_flows,
            final_features_by_flow,
            classifier,
            correlator,
            flow_context_by_id,
        )
        final_status_counts = Counter(
            prediction["prediction_status"]
            for prediction in final_flow_predictions
        )
        final_prediction_accounting = {
            "attempts": (
                final_status_counts["success"] + final_status_counts["error"]
            ),
            "successful_predictions": final_status_counts["success"],
            "errors": final_status_counts["error"],
            "unavailable": final_status_counts["unavailable"],
        }
        device_profiles = device_tracker.get_profiles()
        storage.save_device_profiles(capture_id, device_profiles)
        with capture_metrics_lock:
            if packet_queue is not None:
                capture_accounting["current_queue_depth"] = packet_queue.qsize()
                capture_accounting["packets_remaining_at_shutdown"] = (
                    packet_queue.qsize()
                )
        packet_accounting_summary = {
            "packets_captured": packet_accounting["packets_captured"],
            "packets_processed": packet_accounting["packets_processed"],
            "packets_with_final_outcome": packet_accounting[
                "packets_with_final_outcome"
            ],
            "packets_parsed": packet_accounting["packets_parsed"],
            "packets_dequeued_for_processing": packet_accounting[
                "packets_dequeued_for_processing"
            ],
            "packets_added_to_tracked_flows": packet_accounting[
                "packets_added_to_tracked_flows"
            ],
            "prediction_attempts": packet_accounting["prediction_attempts"],
            "classifier_invocations": packet_accounting["classifier_invocations"],
            "successful_predictions": packet_accounting["successful_predictions"],
            "skipped_predictions": dict(packet_accounting["skipped_predictions"]),
            "prediction_errors": packet_accounting["prediction_errors"],
            "prediction_errors_by_stage": dict(
                packet_accounting["prediction_errors_by_stage"]
            ),
            "packet_processing_errors": packet_accounting[
                "packet_processing_errors"
            ],
            "packet_processing_errors_by_stage": dict(
                packet_accounting["packet_processing_errors_by_stage"]
            ),
        }
        packet_accounting_summary.update(capture_accounting_snapshot())
        traffic_summary = characteristics.get_summary(capture_start, capture_end)
        summary = {
            "capture_start": capture_start.isoformat(),
            "capture_end": capture_end.isoformat(),
            "capture_wall_clock_duration_seconds": traffic_summary[
                "capture_wall_clock_duration_seconds"
            ],
            "capture_active_packet_observation_duration_seconds": traffic_summary[
                "capture_active_packet_observation_duration_seconds"
            ],
            "whole_capture_packet_rate_per_second": traffic_summary[
                "whole_capture_packet_rate_per_second"
            ],
            "capture_active_observation_packet_rate_per_second": traffic_summary[
                "capture_active_observation_packet_rate_per_second"
            ],
            "total_packets": stats.total_packets,
            "total_bytes": stats.total_bytes,
            "protocol_distribution": dict(stats.protocols),
            "active_flows": len(tracker.get_active_flows()),
            "completed_flows": len(tracker.get_completed_flows()),
            "service_distribution": {},
            "packet_accounting": packet_accounting_summary,
            "device_intelligence": {
                "total_observed_devices": len(device_profiles),
                "devices": device_profiles,
            },
            "final_flow_prediction_accounting": final_prediction_accounting,
            "prediction_event_distribution": {},
            "final_completed_flow_prediction_distribution": prediction_distribution(
                final_flow_predictions
            ),
            "behavioral_alert_summary": {},
            "traffic_characteristics": traffic_summary,
            "source_type": "offline" if getattr(args, "pcap_input_path", None) else "live",
            "pcap_export": {
                "available": bool(pcap_path and Path(pcap_path).is_file()),
                "packet_count": pcap_packets_written,
                "file_size_bytes": (
                    Path(pcap_path).stat().st_size
                    if pcap_path and not pcap_error and Path(pcap_path).exists()
                    else 0
                ),
                "error": pcap_error,
                "partial": bool(pcap_error and pcap_packets_written),
            },
        }
        event_distribution = prediction_distribution(intelligence_rows)
        summary["prediction_event_distribution"] = event_distribution
        summary["communication_type_distribution"] = dict(event_distribution)
        for row in intelligence_rows:
            service = row["identified_service"]["service"]
            summary["service_distribution"][service] = summary["service_distribution"].get(service, 0) + 1
        for alert in alerts_rows:
            alert_type = alert["type"]
            summary["behavioral_alert_summary"][alert_type] = summary["behavioral_alert_summary"].get(alert_type, 0) + 1

        storage.finish_capture(capture_id, summary)

        export_dir = Path(args.export_dir)
        export_json(export_dir / "summary.json", summary)
        export_json(export_dir / "intelligence.json", intelligence_rows)
        export_json(export_dir / "prediction_outcomes.json", prediction_outcomes)
        export_json(export_dir / "final_flow_predictions.json", final_flow_predictions)
        export_flow_features_csv(export_dir / "flows.csv", feature_rows)
        export_alerts_csv(export_dir / "alerts.csv", alerts_rows)
        storage.close()

        LOGGER.info("NYX capture complete")
        LOGGER.info(json.dumps(summary, indent=2, default=str))
        publish_update(force=True)
        return {
            "summary": summary,
            "device_profiles": device_profiles,
            "flows": feature_rows,
            "final_flow_predictions": final_flow_predictions,
            "prediction_outcomes": prediction_outcomes,
            "intelligence": intelligence_rows,
            "alerts": alerts_rows,
            "capture_error": capture_error,
        }


def main():
    args = build_parser().parse_args()
    run_capture(args)


if __name__ == "__main__":
    main()
