import type {
  AlertRow,
  CaptureExports,
  CaptureSummary,
  FinalFlowPrediction,
  FlowCsvRow,
  IntelligenceEvent,
  PredictionOutcome,
} from "./types";

const API_BASE_URL = import.meta.env.VITE_NYX_API_URL || "http://127.0.0.1:8000";

export interface CaptureInterface {
  id: string;
  name: string;
  description: string;
  status: string;
  available: boolean;
  addresses: string[];
}

export interface CaptureStatus {
  state: "IDLE" | "STARTING" | "RUNNING" | "STOPPING" | "PROCESSING" | "COMPLETED" | "ERROR";
  session_id: string | null;
  interface: CaptureInterface | null;
  duration_seconds: number;
  started_at: string | null;
  elapsed_seconds: number;
  packet_count: number;
  has_results: boolean;
  pcap_export?: {
    available: boolean;
    file_size_bytes?: number;
    error?: string | null;
  };
  error: { type: string; message: string } | null;
  update_version: number;
  latest_update: CaptureLiveUpdate | null;
}

export interface OledStatus {
  connected: boolean;
  port: string;
  baud_rate: number;
  expression: string;
  last_error: string | null;
  last_connected_at: string | null;
  display_state?: OledCompanionState;
  companion_status?: OledCompanionStatus;
}

export type OledCompanionState =
  | "CLEAR"
  | "ANALYSING"
  | "UNCERTAIN"
  | "ALERT"
  | "IDLE"
  | "DISCONNECTED";

export interface OledCompanionStatus {
  state: OledCompanionState;
  packets: number;
  active_flows: number;
  completed_flows: number;
  alerts: number;
  summary: string;
  expression: string;
}

export type OledExpression =
  | "IDLE"
  | "CURIOUS"
  | "FOCUSED"
  | "SLEEPY"
  | "WAKE"
  | "ALERT"
  | "HAPPY"
  | "CONFUSED"
  | "EXCITED"
  | "LOVE"
  | "SAD";

export type OledButton = "UP" | "DOWN" | "SELECT" | "BACK";
export type OledMenuAction =
  | "LIVE_MONITOR"
  | "SELECT_INTERFACE"
  | "NETWORK_STATUS"
  | "ALERT_SUMMARY"
  | "SYSTEM_INFO"
  | "INSPECT_INTERFACE"
  | "NETWORK_OVERVIEW"
  | "ALERTS"
  | "SETTINGS";

export interface OledInterfaceOption {
  id: string;
  name: string;
}

export interface CaptureLivePacket {
  packet_number?: number;
  timestamp?: string;
  protocol?: string;
  src_ip?: string;
  dst_ip?: string;
  src_port?: number;
  dst_port?: number;
  src_mac?: string;
  dst_mac?: string;
  size?: number;
}

export interface CaptureLiveFlow {
  flow_id: number;
  protocol: string;
  source: [string, number];
  destination: [string, number];
  packet_count: number;
  total_bytes: number;
  inbound_bytes: number;
  outbound_bytes: number;
  first_packet_timestamp: string;
  last_packet_timestamp: string;
  duration_seconds: number;
  active_packet_observation_duration_seconds: number;
  status: string;
}

export interface CaptureLiveUpdate {
  packet?: CaptureLivePacket | null;
  packets?: CaptureLivePacket[];
  flow?: CaptureLiveFlow | null;
  prediction_event?: IntelligenceEvent | null;
  alerts?: Array<Record<string, unknown>>;
  latest_outcome?: PredictionOutcome | null;
  summary?: CaptureSummary;
}

export interface CaptureLiveData {
  latestPacket: CaptureLivePacket | null;
  packets: CaptureLivePacket[];
  flows: CaptureLiveFlow[];
  predictionEvents: IntelligenceEvent[];
  alerts: Array<Record<string, unknown>>;
  summary: CaptureSummary | null;
}

export interface PacketInspection {
  packet_number: number;
  capture_packet_index: number;
  timestamp: string;
  relative_timestamp_seconds: number | null;
  size: number;
  captured_length: number;
  frame_length: number;
  protocol?: string;
  src_ip?: string;
  dst_ip?: string;
  src_port?: number;
  dst_port?: number;
  src_mac?: string;
  dst_mac?: string;
  traffic_direction?: string;
  associated_communication_classification?: string;
  flow_id?: number | null;
  payload_length: number;
  payload_kind: string;
  payload_preview?: {
    hex: string;
    ascii: string;
    preview_length: number;
    truncated: boolean;
  } | null;
  protocol_layers: Array<{
    name: string;
    fields: Record<string, unknown>;
  }>;
  application_metadata: Record<string, Record<string, unknown>>;
  outcome?: Record<string, unknown> | null;
  prediction_event?: IntelligenceEvent | null;
  flow?: Record<string, unknown> | null;
}

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE_URL}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...init?.headers,
    },
  });
  if (!response.ok) {
    const body = await response.json().catch(() => null) as { detail?: unknown } | null;
    const detail = typeof body?.detail === "string" ? body.detail : `HTTP ${response.status}`;
    throw new Error(detail);
  }
  return response.json() as Promise<T>;
}

export function getCaptureInterfaces(): Promise<{ interfaces: CaptureInterface[] }> {
  return requestJson("/api/interfaces");
}

export function getCaptureStatus(): Promise<CaptureStatus> {
  return requestJson("/api/capture/status");
}

export function startCapture(
  interfaceId: string,
  durationSeconds: number,
): Promise<CaptureStatus> {
  return requestJson("/api/capture/start", {
    method: "POST",
    body: JSON.stringify({
      interface_id: interfaceId,
      duration_seconds: durationSeconds,
    }),
  });
}

export function stopCapture(): Promise<CaptureStatus> {
  return requestJson("/api/capture/stop", { method: "POST" });
}

function toFlowRow(flow: Record<string, unknown>): FlowCsvRow {
  return {
    flow_id: String(flow.flow_id ?? ""),
    protocol: String(flow.protocol ?? ""),
    source_ip: String(flow.source_ip ?? ""),
    source_port: String(flow.source_port ?? ""),
    destination_ip: String(flow.destination_ip ?? ""),
    destination_port: String(flow.destination_port ?? ""),
    packet_count: String(flow.packet_count ?? ""),
    total_bytes: String(flow.total_bytes ?? ""),
    first_packet_timestamp: String(flow.first_packet_timestamp ?? ""),
    last_packet_timestamp: String(flow.last_packet_timestamp ?? ""),
    duration_seconds: String(flow.duration_seconds ?? ""),
    active_packet_observation_duration_seconds: String(
      flow.active_packet_observation_duration_seconds ?? "",
    ),
    inbound_bytes: String(flow.inbound_bytes ?? ""),
    outbound_bytes: String(flow.outbound_bytes ?? ""),
    other_bytes: String(flow.other_bytes ?? 0),
  };
}

function toAlertRow(alert: Record<string, unknown>): AlertRow {
  const evidence = alert.evidence;
  return {
    type: String(alert.type ?? ""),
    severity: String(alert.severity ?? ""),
    description: String(alert.description ?? ""),
    evidence: typeof evidence === "string" ? evidence : JSON.stringify(evidence ?? []),
    timestamp: String(alert.timestamp ?? ""),
  };
}

export async function getCaptureResults(): Promise<CaptureExports> {
  const results = await requestJson<{
    summary: CaptureSummary;
    flows: Array<Record<string, unknown>>;
    final_flow_predictions: FinalFlowPrediction[];
    prediction_outcomes: PredictionOutcome[];
    intelligence: IntelligenceEvent[];
    alerts: Array<Record<string, unknown>>;
    capture_session?: { id?: string };
  }>("/api/capture/results");

  return {
    summary: results.summary,
    flows: results.flows.map(toFlowRow),
    finalPredictions: results.final_flow_predictions,
    outcomes: results.prediction_outcomes,
    intelligence: results.intelligence,
    alerts: results.alerts.map(toAlertRow),
    captureId: results.capture_session?.id ?? results.summary.capture_session_id,
    sourceType: results.summary.source_type ?? "snapshot",
    pcapExport: results.summary.pcap_export,
  };
}

export function getPacketInspection(
  packetIndex: number,
  captureId?: string,
): Promise<PacketInspection> {
  const path = captureId
    ? `/api/captures/${encodeURIComponent(captureId)}/packets/${packetIndex}`
    : `/api/capture/packets/${packetIndex}`;
  return requestJson(path);
}

export async function uploadPcap(file: File): Promise<CaptureExports> {
  const form = new FormData();
  form.append("file", file);
  const response = await fetch(`${API_BASE_URL}/api/offline/import`, {
    method: "POST",
    body: form,
  });
  if (!response.ok) {
    const body = await response.json().catch(() => null) as { detail?: unknown } | null;
    throw new Error(typeof body?.detail === "string" ? body.detail : `PCAP import failed (HTTP ${response.status}).`);
  }
  const results = await response.json() as {
    summary: CaptureSummary & { source_type?: "offline"; pcap_export?: CaptureExports["pcapExport"] };
    flows: Array<Record<string, unknown>>;
    final_flow_predictions: FinalFlowPrediction[];
    prediction_outcomes: PredictionOutcome[];
    intelligence: IntelligenceEvent[];
    alerts: Array<Record<string, unknown>>;
    capture_session?: { id?: string; source_type?: "offline" };
  };
  return {
    summary: results.summary,
    flows: results.flows.map(toFlowRow),
    finalPredictions: results.final_flow_predictions,
    outcomes: results.prediction_outcomes,
    intelligence: results.intelligence,
    alerts: results.alerts.map(toAlertRow),
    captureId: results.capture_session?.id,
    sourceType: results.capture_session?.source_type ?? "offline",
    pcapExport: results.summary.pcap_export,
  };
}

export async function downloadCapturePcap(captureId?: string): Promise<void> {
  const path = captureId
    ? `/api/captures/${encodeURIComponent(captureId)}/pcap`
    : "/api/capture/pcap";
  const response = await fetch(`${API_BASE_URL}${path}`);
  if (!response.ok) {
    const body = await response.json().catch(() => null) as { detail?: unknown } | null;
    throw new Error(typeof body?.detail === "string" ? body.detail : `PCAP download failed (HTTP ${response.status}).`);
  }
  const blob = await response.blob();
  const disposition = response.headers.get("content-disposition") ?? "";
  const filename = disposition.match(/filename="?([^";]+)"?/i)?.[1] ?? "NYX_capture.pcap";
  const objectUrl = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = objectUrl;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(objectUrl);
}

export function openCaptureSocket(): WebSocket {
  const websocketUrl = API_BASE_URL.replace(/^http/, "ws");
  return new WebSocket(`${websocketUrl}/api/ws/capture`);
}

export function getOledStatus(): Promise<OledStatus> {
  return requestJson("/api/oled/status");
}

export function setOledExpression(expression: OledExpression): Promise<{
  queued: boolean;
  status: OledStatus;
}> {
  return requestJson("/api/oled/expression", {
    method: "POST",
    body: JSON.stringify({ expression }),
  });
}

export function sendOledButton(button: OledButton): Promise<{
  accepted: boolean;
  button: OledButton;
  device_forwarded: boolean;
}> {
  return requestJson("/api/oled/button", {
    method: "POST",
    body: JSON.stringify({ button }),
  });
}

export function setOledInterfaceOptions(
  interfaces: OledInterfaceOption[],
  selectedInterfaceId: string | null,
): Promise<{ interface_count: number; selected_interface_id: string | null }> {
  return requestJson("/api/oled/interfaces", {
    method: "POST",
    body: JSON.stringify({
      interfaces,
      selected_interface_id: selectedInterfaceId,
    }),
  });
}

export function openOledSocket(): WebSocket {
  const websocketUrl = API_BASE_URL.replace(/^http/, "ws");
  return new WebSocket(`${websocketUrl}/api/ws/oled`);
}

export function emptyCaptureLiveData(): CaptureLiveData {
  return {
    latestPacket: null,
    packets: [],
    flows: [],
    predictionEvents: [],
    alerts: [],
    summary: null,
  };
}
