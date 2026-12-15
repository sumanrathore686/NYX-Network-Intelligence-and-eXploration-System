import asyncio
from contextlib import asynccontextmanager
from datetime import datetime
import logging
import os
from pathlib import Path
import sqlite3
import tempfile
import threading
import time

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi import File, UploadFile
from fastapi.responses import FileResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from typing import Literal

from capture.controller import CaptureAlreadyRunning, CaptureController
from capture.offline import MAX_PCAP_UPLOAD_BYTES, OfflineCaptureService
from capture.pcap import inspect_pcap_packet
from analysis.device_intelligence import DeviceIntelligenceService
from oled import OledSerialBridge, expression_for_state


LOGGER = logging.getLogger("nyx.api")
ACTIVITY_EXPRESSION_PRIORITIES = {
    "SLEEPY": 0,
    "IDLE": 1,
    "FOCUSED": 2,
    "CURIOUS": 3,
    "WAKE": 4,
    "ALERT": 5,
}
ACTIVITY_EXPRESSION_MINIMUM_SECONDS = {
    "WAKE": 0.6,
    "CURIOUS": 1.0,
    "FOCUSED": 0.4,
    "ALERT": 3.0,
}
ACTIVITY_IDLE_AFTER_SECONDS = 2.0


class CaptureStartRequest(BaseModel):
    interface_id: str = Field(min_length=1)
    duration_seconds: int = Field(default=0, ge=0, le=86400)


class OledExpressionRequest(BaseModel):
    expression: Literal[
        "IDLE", "CURIOUS", "FOCUSED", "SLEEPY", "WAKE", "ALERT", "HAPPY",
        "CONFUSED", "EXCITED", "LOVE", "SAD",
    ]


class OledButtonRequest(BaseModel):
    button: Literal["UP", "DOWN", "SELECT", "BACK"]


class OledInterfaceOptionRequest(BaseModel):
    id: str = Field(min_length=1, max_length=256)
    name: str = Field(min_length=1, max_length=256)


class OledInterfaceOptionsRequest(BaseModel):
    interfaces: list[OledInterfaceOptionRequest]
    selected_interface_id: str | None = None


class OledEventHub:
    def __init__(self):
        self._clients = set()

    def subscribe(self):
        queue = asyncio.Queue(maxsize=32)
        self._clients.add(queue)
        return queue

    def unsubscribe(self, queue):
        self._clients.discard(queue)

    def publish_nowait(self, event):
        for client in tuple(self._clients):
            if client.full():
                try:
                    client.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            client.put_nowait(event)


def _is_meaningful_alert(alert):
    if not isinstance(alert, dict):
        return False
    severity = str(alert.get("severity", "")).upper()
    alert_type = str(alert.get("type", "")).upper()
    return severity in {"MEDIUM", "HIGH"} and alert_type != "UNCOMMON_DESTINATION_PORT"


def _is_uncertain_prediction(prediction):
    if not isinstance(prediction, dict):
        return False
    status = str(
        prediction.get(
            "classification_status",
            prediction.get("prediction_status", ""),
        )
    ).lower()
    confidence = str(prediction.get("confidence_category", "")).lower()
    label = str(
        prediction.get("predicted_communication_type", "")
    ).lower()
    return (
        prediction.get("insufficient_evidence") is True
        or status in {
            "insufficient_evidence",
            "low_confidence",
            "ambiguous",
            "unknown",
            "error",
            "unavailable",
        }
        or confidence in {"low", "insufficient"}
        or "unknown" in label
        or "insufficient evidence" in label
    )


def build_companion_status(
    capture_state,
    summary=None,
    alerts=None,
    prediction_event=None,
    final_predictions=None,
    expression=None,
    summary_message=None,
):
    summary = summary if isinstance(summary, dict) else {}
    alert_rows = alerts if isinstance(alerts, list) else []
    significant_alerts = [
        alert for alert in alert_rows if _is_meaningful_alert(alert)
    ]
    if capture_state == "STARTING":
        state = "ANALYSING"
        message = "CAPTURE STARTING"
        default_expression = "WAKE"
    elif capture_state == "PROCESSING":
        state = "ANALYSING"
        message = "FINAL ANALYSIS"
        default_expression = "FOCUSED"
    elif capture_state == "STOPPING":
        state = "ANALYSING"
        message = "STOPPING CAPTURE"
        default_expression = "FOCUSED"
    elif significant_alerts:
        state = "ALERT"
        message = f"{len(significant_alerts)} SUSPICIOUS"
        default_expression = "ALERT"
    elif capture_state == "RUNNING":
        state = "ANALYSING"
        message = "LISTENING"
        default_expression = "IDLE"
    elif capture_state == "COMPLETED":
        state = "CLEAR"
        message = "INSPECTION DONE"
        default_expression = "HAPPY"
    elif capture_state == "ERROR":
        state = "IDLE"
        message = "CAPTURE ERROR"
        default_expression = "SLEEPY"
    elif capture_state == "DISCONNECTED":
        state = "DISCONNECTED"
        message = "BACKEND LOST"
        default_expression = "SLEEPY"
    else:
        state = "IDLE"
        message = "WAITING"
        default_expression = "SLEEPY"

    if expression is not None:
        default_expression = expression
    if summary_message is not None:
        message = summary_message

    def count(name):
        value = summary.get(name, 0)
        return value if isinstance(value, int) and not isinstance(value, bool) else 0

    return {
        "state": state,
        "packets": max(0, count("total_packets")),
        "active_flows": max(0, count("active_flows")),
        "completed_flows": max(0, count("completed_flows")),
        "alerts": len(significant_alerts),
        "summary": message,
        "expression": default_expression,
    }


def create_app(controller=None, oled_bridge=None):
    capture_controller = controller or CaptureController(
        model_path=os.getenv("NYX_MODEL_PATH") or None,
        database_path=os.getenv("NYX_DATABASE_PATH") or None,
        export_dir=os.getenv("NYX_EXPORT_DIR") or None,
    )
    serial_bridge = oled_bridge or OledSerialBridge()
    device_intelligence = DeviceIntelligenceService(
        getattr(capture_controller, "database_path", None)
    )
    offline_service = OfflineCaptureService(
        project_root=capture_controller.project_root,
        export_dir=capture_controller.export_dir,
    )
    event_hub = OledEventHub()
    app_loop = None
    companion_status = build_companion_status("IDLE")
    companion_status_lock = threading.Lock()
    tracked_session_id = None
    tracked_capture_state = "IDLE"
    tracked_alerts = []
    latest_prediction = None
    activity_lock = threading.RLock()
    activity = {
        "capture_state": "IDLE",
        "expression": "SLEEPY",
        "expression_since": time.monotonic(),
        "message": "WAITING",
        "pending": None,
        "last_activity": None,
        "has_alert": False,
        "seen_flows": set(),
        "seen_devices": set(),
        "seen_services": set(),
        "seen_patterns": set(),
    }

    def set_activity_expression(expression, message):
        now = time.monotonic()
        with activity_lock:
            if expression == "ALERT":
                activity["has_alert"] = True
            elif activity["has_alert"] and activity["capture_state"] in {
                "STARTING", "RUNNING", "STOPPING", "PROCESSING"
            }:
                expression = "ALERT"
                message = activity["message"]

            current = activity["expression"]
            if expression == current:
                activity["message"] = message
                activity["pending"] = None
                return current, activity["message"]

            elapsed = now - activity["expression_since"]
            held_for = ACTIVITY_EXPRESSION_MINIMUM_SECONDS.get(current, 0)
            if (
                ACTIVITY_EXPRESSION_PRIORITIES[expression]
                < ACTIVITY_EXPRESSION_PRIORITIES[current]
                and elapsed < held_for
            ):
                pending = activity["pending"]
                if (
                    pending is None
                    or ACTIVITY_EXPRESSION_PRIORITIES[expression]
                    >= ACTIVITY_EXPRESSION_PRIORITIES[pending[0]]
                ):
                    activity["pending"] = (expression, message)
                return current, activity["message"]

            activity["expression"] = expression
            activity["expression_since"] = now
            activity["message"] = message
            activity["pending"] = None
            return expression, message

    def settle_activity_expression():
        with activity_lock:
            active = activity["capture_state"] == "RUNNING"
            idle_due = (
                active
                and activity["last_activity"] is not None
                and time.monotonic() - activity["last_activity"]
                >= ACTIVITY_IDLE_AFTER_SECONDS
                and not activity["has_alert"]
            )
        if idle_due:
            set_activity_expression("IDLE", "NO ACTIVITY")

        with activity_lock:
            pending = activity["pending"]
            elapsed = time.monotonic() - activity["expression_since"]
            held_for = ACTIVITY_EXPRESSION_MINIMUM_SECONDS.get(
                activity["expression"], 0
            )
            if pending is not None and elapsed >= held_for:
                activity["expression"], activity["message"] = pending
                activity["expression_since"] = time.monotonic()
                activity["pending"] = None
                return activity["expression"], activity["message"]
            return activity["expression"], activity["message"]

    @asynccontextmanager
    async def lifespan(_app):
        nonlocal app_loop
        app_loop = asyncio.get_running_loop()

        def publish_from_thread(event):
            if app_loop is not None and app_loop.is_running():
                app_loop.call_soon_threadsafe(event_hub.publish_nowait, event)

        def apply_companion_status(status):
            nonlocal companion_status
            serial_bridge.set_companion_status(status)
            with companion_status_lock:
                companion_status = dict(status)
            publish_from_thread({
                "type": "companion_status",
                "status": dict(status),
            })

        def on_capture_event(event):
            nonlocal tracked_session_id, tracked_capture_state
            nonlocal tracked_alerts, latest_prediction
            event_type = event.get("type")
            capture_status = capture_controller.get_status()
            state = (
                event.get("state")
                if event_type == "capture_status"
                else capture_status.get("state", "IDLE")
            )
            if (
                event_type == "capture_update"
                and state == "IDLE"
                and tracked_capture_state in {
                    "STARTING", "RUNNING", "STOPPING", "PROCESSING"
                }
            ):
                state = tracked_capture_state
            session_id = capture_status.get("session_id")
            if (
                state in {"STARTING", "RUNNING"}
                and (
                    session_id != tracked_session_id
                    or tracked_capture_state not in {
                        "STARTING", "RUNNING", "STOPPING", "PROCESSING"
                    }
                )
            ):
                tracked_session_id = session_id
                tracked_alerts = []
                latest_prediction = None
                with activity_lock:
                    activity.update({
                        "capture_state": state,
                        "expression": "WAKE" if state == "STARTING" else "IDLE",
                        "expression_since": time.monotonic(),
                        "message": "CAPTURE STARTING" if state == "STARTING" else "LISTENING",
                        "pending": None,
                        "last_activity": time.monotonic(),
                        "has_alert": False,
                        "seen_flows": set(),
                        "seen_devices": set(),
                        "seen_services": set(),
                        "seen_patterns": set(),
                    })

            update = event.get("update") or {}
            if event_type == "capture_update":
                with activity_lock:
                    tracked_alerts.extend(
                        alert for alert in (update.get("alerts") or [])
                        if _is_meaningful_alert(alert)
                    )
                    if isinstance(update.get("prediction_event"), dict):
                        latest_prediction = update["prediction_event"]
            expression_override = None
            message_override = None
            if event_type == "capture_status":
                if state in {"STARTING", "RUNNING"}:
                    with activity_lock:
                        activity["capture_state"] = state
                        activity["last_activity"] = time.monotonic()
                    target = "WAKE" if state == "STARTING" else "IDLE"
                    message = "CAPTURE STARTING" if state == "STARTING" else "LISTENING"
                    expression_override, message_override = set_activity_expression(
                        target, message
                    )
                elif state in {"STOPPING", "PROCESSING"}:
                    with activity_lock:
                        activity["capture_state"] = state
                        activity["pending"] = None
                    expression_override = "FOCUSED"
                    message_override = (
                        "STOPPING CAPTURE" if state == "STOPPING" else "FINAL ANALYSIS"
                    )
                else:
                    with activity_lock:
                        activity["capture_state"] = state
                        activity["pending"] = None
            elif event_type == "capture_update" and state == "RUNNING":
                intelligence = update.get("device_intelligence")
                changed_devices = (
                    intelligence.get("devices", [])
                    if isinstance(intelligence, dict) else []
                )
                packet_activity = bool(
                    update.get("packet")
                    or update.get("packets")
                    or update.get("flow")
                    or update.get("prediction_event")
                    or update.get("alerts")
                    or changed_devices
                )
                if packet_activity:
                    with activity_lock:
                        activity["last_activity"] = time.monotonic()

                    significant = any(
                        _is_meaningful_alert(alert)
                        for alert in (update.get("alerts") or [])
                    )
                    discoveries = []
                    flow = update.get("flow")
                    if isinstance(flow, dict) and flow.get("flow_id") is not None:
                        flow_id = str(flow["flow_id"])
                        with activity_lock:
                            if flow_id not in activity["seen_flows"]:
                                activity["seen_flows"].add(flow_id)
                                discoveries.append("NEW FLOW")

                    devices = changed_devices
                    for device in devices if isinstance(devices, list) else []:
                        if not isinstance(device, dict) or not device.get("device_id"):
                            continue
                        device_id = str(device["device_id"])
                        with activity_lock:
                            if device_id not in activity["seen_devices"]:
                                activity["seen_devices"].add(device_id)
                                discoveries.append("NEW DEVICE")

                    prediction = update.get("prediction_event")
                    if isinstance(prediction, dict):
                        identified_service = prediction.get("identified_service")
                        service = (
                            identified_service.get("service")
                            if isinstance(identified_service, dict) else None
                        )
                        if service and str(service).upper() != "UNKNOWN":
                            service = str(service).upper()
                            with activity_lock:
                                if service not in activity["seen_services"]:
                                    activity["seen_services"].add(service)
                                    discoveries.append("NEW SERVICE")
                        pattern = prediction.get("predicted_communication_type")
                        if pattern:
                            pattern = str(pattern).upper()
                            with activity_lock:
                                if pattern not in activity["seen_patterns"]:
                                    activity["seen_patterns"].add(pattern)
                                    discoveries.append("NEW PATTERN")

                    if significant:
                        target, message = "ALERT", "SECURITY ALERT"
                    elif discoveries:
                        target, message = "CURIOUS", discoveries[0]
                    elif _is_uncertain_prediction(prediction):
                        target, message = "CURIOUS", "LOW EVIDENCE"
                    else:
                        target, message = "FOCUSED", "ANALYSING"
                    expression_override, message_override = set_activity_expression(
                        target, message
                    )
            results = (
                capture_controller.get_results()
                if state in {"COMPLETED", "ERROR"} else None
            )
            result_summary = (results or {}).get("summary", {})
            latest_update = capture_status.get("latest_update") or {}
            summary = result_summary if results is not None else (
                update.get("summary") or latest_update.get("summary") or {}
            )
            alert_rows = (
                (results or {}).get("alerts", [])
                if results is not None else tracked_alerts
            )
            final_predictions = (results or {}).get("final_flow_predictions", [])
            prediction_event = update.get("prediction_event") or latest_prediction
            derived_status = build_companion_status(
                state,
                summary,
                alert_rows,
                prediction_event,
                final_predictions,
                expression=expression_override,
                summary_message=message_override,
            )
            tracked_capture_state = state
            apply_companion_status(derived_status)
            publish_from_thread(event)

        async def refresh_live_expression():
            while True:
                await asyncio.sleep(0.25)
                status = capture_controller.get_status()
                if status.get("state") != "RUNNING":
                    continue
                expression, message = settle_activity_expression()
                with companion_status_lock:
                    current_companion_status = dict(companion_status)
                with activity_lock:
                    if (
                        expression == current_companion_status.get("expression")
                        and message == current_companion_status.get("summary")
                    ):
                        continue
                    alerts_snapshot = list(tracked_alerts)
                    prediction_snapshot = latest_prediction
                summary = (status.get("latest_update") or {}).get("summary", {})
                derived_status = build_companion_status(
                    "RUNNING",
                    summary,
                    alerts_snapshot,
                    prediction_snapshot,
                    expression=expression,
                    summary_message=message,
                )
                apply_companion_status(derived_status)

        serial_bridge.set_companion_status(companion_status)
        serial_bridge.set_event_handler(publish_from_thread)
        capture_controller.set_event_callback(on_capture_event)
        serial_bridge.start()
        activity_task = asyncio.create_task(refresh_live_expression())
        try:
            yield
        finally:
            activity_task.cancel()
            try:
                await activity_task
            except asyncio.CancelledError:
                pass
            capture_controller.shutdown()
            serial_bridge.stop()
            capture_controller.set_event_callback(None)
            app_loop = None

    app = FastAPI(title="NYX Capture API", lifespan=lifespan)
    app.state.capture_controller = capture_controller
    app.state.oled_bridge = serial_bridge
    app.state.oled_event_hub = event_hub
    app.state.offline_capture_service = offline_service
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "http://127.0.0.1:5173",
            "http://localhost:5173",
            "http://127.0.0.1:5174",
            "http://localhost:5174",
        ],
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type"],
    )

    @app.get("/api/health")
    def health():
        return {"status": "ok"}

    @app.get("/api/oled/status")
    def oled_status():
        status = serial_bridge.get_status()
        with companion_status_lock:
            current_companion_status = dict(companion_status)
        status["companion_status"] = current_companion_status
        status["display_state"] = (
            current_companion_status["state"]
            if status.get("connected") else "DISCONNECTED"
        )
        return status

    @app.post("/api/oled/expression")
    def set_oled_expression(request: OledExpressionRequest):
        status = serial_bridge.set_expression(request.expression)
        return {"queued": True, "status": status}

    @app.post("/api/oled/button")
    def oled_button(request: OledButtonRequest):
        device_forwarded = serial_bridge.send_button(request.button)
        event_hub.publish_nowait({
            "type": "button",
            "button": request.button,
            "source": "keyboard",
        })
        return {
            "accepted": True,
            "button": request.button,
            "device_forwarded": device_forwarded,
        }

    @app.post("/api/oled/interfaces")
    def set_oled_interfaces(request: OledInterfaceOptionsRequest):
        interfaces = [
            {"id": option.id, "name": option.name}
            for option in request.interfaces
        ]
        try:
            return serial_bridge.set_interface_options(
                interfaces,
                request.selected_interface_id,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.get("/api/interfaces")
    def interfaces():
        return {"interfaces": capture_controller.list_interfaces()}

    @app.get("/api/capture/status")
    def capture_status():
        return capture_controller.get_status()

    @app.post("/api/capture/start")
    def start_capture(request: CaptureStartRequest):
        try:
            return capture_controller.start(
                request.interface_id, request.duration_seconds
            )
        except CaptureAlreadyRunning as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.post("/api/capture/stop")
    def stop_capture():
        try:
            return capture_controller.stop()
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.get("/api/capture/results")
    def capture_results():
        results = capture_controller.get_results()
        if results is None:
            raise HTTPException(
                status_code=404, detail="No completed capture results are available."
            )
        return results

    def get_device_inventory():
        status = capture_controller.get_status()
        latest_update = status.get("latest_update")
        live_snapshot = (
            latest_update.get("device_intelligence")
            if isinstance(latest_update, dict) else None
        )
        if hasattr(capture_controller, "get_live_device_profiles"):
            live_profiles = capture_controller.get_live_device_profiles()
        else:
            live_profiles = (
                live_snapshot.get("devices", [])
                if isinstance(live_snapshot, dict) else []
            )
        if not isinstance(live_profiles, list):
            live_profiles = []
        capture_active = status.get("state") in {
            "STARTING", "RUNNING", "STOPPING", "PROCESSING"
        }
        try:
            return device_intelligence.get_inventory(
                live_profiles=live_profiles if capture_active else None,
                capture_active=capture_active,
            )
        except sqlite3.Error as exc:
            LOGGER.exception("Device inventory history could not be loaded")
            raise HTTPException(
                status_code=503,
                detail="Device history is temporarily unavailable.",
            ) from exc

    @app.get("/api/devices")
    def devices():
        inventory = get_device_inventory()
        fields = (
            "device_id", "identifier", "scope", "identification_status",
            "ip_addresses", "mac_addresses", "first_seen", "last_seen",
            "packet_count", "total_bytes", "bytes_sent", "bytes_received",
            "average_packet_size", "observed_packet_rate_per_second",
            "destination_count", "observed_flow_count", "active_flow_count",
            "completed_flow_count", "activity_status", "presence_status",
            "capture_count",
        )
        return {
            "summary": inventory["summary"],
            "devices": [
                {field: device.get(field) for field in fields}
                for device in inventory["devices"]
            ],
        }

    @app.get("/api/devices/{device_id}")
    def device_profile(device_id: str):
        inventory = get_device_inventory()
        device = next(
            (
                row for row in inventory["devices"]
                if row["device_id"] == device_id
            ),
            None,
        )
        if device is None:
            raise HTTPException(status_code=404, detail="Device was not observed.")
        return device

    @app.get("/api/devices/{device_id}/activity")
    def device_activity(device_id: str):
        device = device_profile(device_id)
        return {
            "device_id": device_id,
            "activity": device["activity"],
            "baseline": device["baseline"],
        }

    @app.get("/api/devices/{device_id}/destinations")
    def device_destinations(device_id: str):
        device = device_profile(device_id)
        return {
            "device_id": device_id,
            "destinations": device["destinations"],
        }

    @app.get("/api/devices/{device_id}/statistics")
    def device_statistics(device_id: str):
        device = device_profile(device_id)
        return {
            "device_id": device_id,
            "packet_count": device["packet_count"],
            "total_bytes": device["total_bytes"],
            "bytes_sent": device["bytes_sent"],
            "bytes_received": device["bytes_received"],
            "average_packet_size": device["average_packet_size"],
            "observed_packet_rate_per_second": (
                device.get("observed_packet_rate_per_second")
            ),
            "destination_count": device["destination_count"],
            "observed_flow_count": device["observed_flow_count"],
            "active_flow_count": device["active_flow_count"],
            "completed_flow_count": device["completed_flow_count"],
            "baseline": device["baseline"],
            "protocol_distribution": device["protocol_distribution"],
            "service_distribution": device["service_distribution"],
            "communication_type_distribution": (
                device["communication_type_distribution"]
            ),
        }

    @app.get("/api/devices/{device_id}/alerts")
    def device_alerts(device_id: str):
        device = device_profile(device_id)
        return {"device_id": device_id, "alerts": device["alerts"]}

    @app.get("/api/devices/{device_id}/insights")
    def device_insights(device_id: str):
        device = device_profile(device_id)
        return {
            "device_id": device_id,
            "activity_status": device["activity_status"],
            "baseline": device["baseline"],
            "insights": device["insights"],
            "alerts": device["alerts"],
        }

    def get_capture_archive(capture_id):
        offline = offline_service.get_session(capture_id)
        if offline is not None:
            return offline["pcap_path"], offline["results"], offline["metadata"]
        status = capture_controller.get_status()
        if capture_id != status.get("session_id"):
            return None, None, None
        path = capture_controller.get_pcap_path(capture_id)
        results = capture_controller.get_results()
        metadata = (
            results.get("capture_session")
            if results else {
                "id": capture_id,
                "source_type": "live",
                "started_at": status.get("started_at"),
                "interface": status.get("interface"),
            }
        )
        return path, results, metadata

    def pcap_file_ready(path):
        return bool(path and path.is_file() and path.stat().st_size >= 24)

    def packet_detail(capture_id, packet_index):
        pcap_path, results, _metadata = get_capture_archive(capture_id)
        if not pcap_file_ready(pcap_path):
            raise HTTPException(
                status_code=404,
                detail="Packet details require an available original-packet PCAP.",
            )
        try:
            details = inspect_pcap_packet(pcap_path, packet_index)
        except IndexError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(
                status_code=422,
                detail=f"Packet details could not be decoded: {exc}",
            ) from exc

        results = results or {}
        outcomes = results.get("prediction_outcomes", [])
        selected_outcome = next(
            (
                outcome for outcome in outcomes
                if outcome.get("capture_packet_index") == packet_index
            ),
            None,
        )
        event = None
        if selected_outcome and selected_outcome.get("outcome") == "predicted":
            predicted_index = sum(
                1 for outcome in outcomes
                if outcome.get("capture_packet_index", 0) < packet_index
                and outcome.get("outcome") == "predicted"
            )
            intelligence = results.get("intelligence", [])
            if predicted_index < len(intelligence):
                event = intelligence[predicted_index]
        flow_id = selected_outcome.get("flow_id") if selected_outcome else None
        flows = results.get("flows", [])
        details["flow_id"] = flow_id
        details["outcome"] = selected_outcome
        details["prediction_event"] = event
        details["traffic_direction"] = (
            event.get("traffic_direction") if event else None
        )
        details["associated_communication_classification"] = (
            event.get("predicted_communication_type") if event else None
        )
        details["flow"] = next(
            (flow for flow in flows if str(flow.get("flow_id")) == str(flow_id)),
            None,
        )
        return details

    @app.post("/api/offline/import")
    async def import_offline_pcap(file: UploadFile = File(...)):
        filename = Path(file.filename or "").name
        temporary_path = None
        try:
            offline_service.capture_dir.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                mode="wb",
                suffix=".upload",
                prefix="nyx-import-",
                dir=offline_service.capture_dir,
                delete=False,
            ) as staged_file:
                temporary_path = Path(staged_file.name)
                total_bytes = 0
                while True:
                    chunk = await file.read(1024 * 1024)
                    if not chunk:
                        break
                    total_bytes += len(chunk)
                    if total_bytes > MAX_PCAP_UPLOAD_BYTES:
                        raise HTTPException(
                            status_code=413,
                            detail=(
                                "PCAP exceeds the "
                                f"{MAX_PCAP_UPLOAD_BYTES // (1024 * 1024)} MiB upload limit."
                            ),
                        )
                    staged_file.write(chunk)
            return await asyncio.to_thread(
                offline_service.import_capture,
                temporary_path,
                filename,
            )
        except HTTPException:
            raise
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(
                status_code=500,
                detail=f"Offline capture analysis failed: {exc}",
            ) from exc
        finally:
            await file.close()
            if temporary_path and temporary_path.is_file():
                temporary_path.unlink()

    @app.get("/api/captures/history")
    def capture_history():
        history = offline_service.get_history()
        status = capture_controller.get_status()
        if status.get("session_id"):
            history.insert(0, {
                "id": status["session_id"],
                "source_type": "live",
                "interface": status.get("interface"),
                "started_at": status.get("started_at"),
                "packet_count": status.get("packet_count", 0),
                "file_size_bytes": status.get("pcap_export", {}).get(
                    "file_size_bytes", 0
                ),
                "export_available": status.get("pcap_export", {}).get(
                    "available", False
                ),
            })
        return {"captures": history}

    @app.get("/api/capture/pcap")
    def download_capture_pcap():
        status = capture_controller.get_status()
        pcap_path, _results, metadata = get_capture_archive(status.get("session_id"))
        if not pcap_file_ready(pcap_path):
            raise HTTPException(
                status_code=404,
                detail="No original-packet PCAP is available for this capture.",
            )
        started = (
            metadata.get("imported_at")
            or metadata.get("started_at")
            or status.get("started_at")
        )
        try:
            file_stamp = datetime.fromisoformat(started).strftime("%Y-%m-%d_%H%M%S")
        except (TypeError, ValueError):
            file_stamp = "capture"
        return FileResponse(
            pcap_path,
            media_type="application/vnd.tcpdump.pcap",
            filename=f"NYX_capture_{file_stamp}.pcap",
        )

    @app.get("/api/captures/{capture_id}/pcap")
    def download_archived_pcap(capture_id: str):
        pcap_path, _results, metadata = get_capture_archive(capture_id)
        if not pcap_file_ready(pcap_path):
            raise HTTPException(
                status_code=404,
                detail="No original-packet PCAP is available for this capture.",
            )
        stamp = (
            metadata.get("imported_at")
            or metadata.get("started_at")
            or "capture"
        )
        try:
            file_stamp = datetime.fromisoformat(stamp).strftime("%Y-%m-%d_%H%M%S")
        except (TypeError, ValueError):
            file_stamp = "capture"
        return FileResponse(
            pcap_path,
            media_type="application/vnd.tcpdump.pcap",
            filename=f"NYX_capture_{file_stamp}.pcap",
        )

    @app.get("/api/capture/packets/{packet_index}")
    def capture_packet_details(packet_index: int):
        status = capture_controller.get_status()
        return packet_detail(status.get("session_id"), packet_index)

    @app.get("/api/captures/{capture_id}/packets/{packet_index}")
    def archived_packet_details(capture_id: str, packet_index: int):
        return packet_detail(capture_id, packet_index)

    @app.websocket("/api/ws/capture")
    async def capture_updates(websocket: WebSocket):
        await websocket.accept()
        last_version = -1
        last_sent_at = 0.0
        try:
            while True:
                status = capture_controller.get_status()
                version = status["update_version"]
                now = time.monotonic()
                if version != last_version:
                    await websocket.send_json({
                        "type": "capture_update",
                        "status": status,
                    })
                    last_version = version
                    last_sent_at = now
                elif now - last_sent_at >= 1.0:
                    await websocket.send_json({
                        "type": "heartbeat",
                        "status": status,
                    })
                    last_sent_at = now
                await asyncio.sleep(0.2)
        except WebSocketDisconnect:
            return

    @app.websocket("/api/ws/oled")
    async def oled_events(websocket: WebSocket):
        await websocket.accept()
        client = event_hub.subscribe()
        await websocket.send_json({
            "type": "oled_status",
            "status": serial_bridge.get_status(),
        })
        try:
            while True:
                try:
                    event = await asyncio.wait_for(client.get(), timeout=1.0)
                except asyncio.TimeoutError:
                    await websocket.send_json({
                        "type": "oled_status",
                        "status": serial_bridge.get_status(),
                    })
                    continue
                await websocket.send_json(event)
        except WebSocketDisconnect:
            return
        finally:
            event_hub.unsubscribe(client)

    return app


app = create_app()
