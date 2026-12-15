export interface DeviceInsight {
  device_id: string;
  status: string;
  what_changed: string;
  observed: string;
  why_flagged: string;
  occurred_at: string | null;
  severity: string;
  confidence: string;
  limitations: string[];
}

export interface DeviceDestination {
  ip: string;
  scope?: string;
  hostname: string | null;
  packet_count: number;
  bytes: number;
  ports: number[];
  protocols: Record<string, number>;
  services: Record<string, number>;
  first_seen?: string | null;
  last_seen?: string | null;
}

export interface DeviceActivity {
  bucket_start: string;
  first_seen: string;
  last_seen: string;
  packet_count: number;
  total_bytes: number;
  bytes_sent: number;
  bytes_received: number;
  destinations: string[];
  protocol_distribution: Record<string, number>;
  service_distribution: Record<string, number>;
  prediction_events?: Array<Record<string, unknown>>;
  alerts: Array<Record<string, unknown>>;
  capture_id?: number;
}

export interface DeviceProfile {
  device_id: string;
  identifier: string;
  scope: string;
  identification_status: "identified" | "partially_identified" | "unknown";
  ip_addresses: string[];
  mac_addresses: string[];
  first_seen: string | null;
  last_seen: string | null;
  packet_count: number;
  total_bytes: number;
  bytes_sent: number;
  bytes_received: number;
  average_packet_size: number;
  observed_packet_rate_per_second: number | null;
  destination_count: number;
  observed_flow_count: number;
  active_flow_count: number;
  completed_flow_count: number;
  activity_status: string;
  presence_status: string;
  capture_count: number;
  destinations: DeviceDestination[];
  activity: DeviceActivity[];
  protocol_distribution: Record<string, number>;
  service_distribution: Record<string, number>;
  communication_type_distribution: Record<string, number>;
  prediction_events: Array<Record<string, unknown>>;
  alerts: Array<Record<string, unknown>>;
  baseline: {
    status: string;
    sample_count: number;
    minimum_samples: number;
    average_packets_per_capture: number | null;
    average_bytes_per_capture: number | null;
    average_destinations_per_capture: number | null;
    average_packet_rate_per_second: number | null;
  };
  insights: DeviceInsight[];
}

export type DeviceInventoryItem = Omit<
  DeviceProfile,
  | "destinations"
  | "activity"
  | "protocol_distribution"
  | "service_distribution"
  | "communication_type_distribution"
  | "prediction_events"
  | "alerts"
  | "baseline"
  | "insights"
>;

export interface DeviceInventoryResponse {
  summary: {
    total_observed_devices: number;
    currently_active_devices: number;
    changed_activity_devices: number;
    unusual_activity_devices: number;
    total_device_bytes: number;
    most_active_device: {
      device_id: string;
      identifier: string;
      total_bytes: number;
    } | null;
    recently_discovered_devices: Array<{
      device_id: string;
      identifier: string;
      first_seen: string | null;
    }>;
    traffic_total_note: string;
  };
  devices: DeviceInventoryItem[];
}

const API_BASE_URL = import.meta.env.VITE_NYX_API_URL || "http://127.0.0.1:8000";

async function requestJson<T>(path: string): Promise<T> {
  const response = await fetch(`${API_BASE_URL}${path}`);
  if (!response.ok) {
    const body = await response.json().catch(() => null) as { detail?: unknown } | null;
    const detail = typeof body?.detail === "string"
      ? body.detail
      : `HTTP ${response.status}`;
    throw new Error(detail);
  }
  return response.json() as Promise<T>;
}

export function getDevices(): Promise<DeviceInventoryResponse> {
  return requestJson("/api/devices");
}

export function getDevice(deviceId: string): Promise<DeviceProfile> {
  return requestJson(`/api/devices/${encodeURIComponent(deviceId)}`);
}

export function getDeviceActivity(
  deviceId: string,
): Promise<{ device_id: string; activity: DeviceActivity[]; baseline: DeviceProfile["baseline"] }> {
  return requestJson(`/api/devices/${encodeURIComponent(deviceId)}/activity`);
}

export function getDeviceDestinations(
  deviceId: string,
): Promise<{ device_id: string; destinations: DeviceDestination[] }> {
  return requestJson(`/api/devices/${encodeURIComponent(deviceId)}/destinations`);
}

export function getDeviceStatistics(
  deviceId: string,
): Promise<{
  device_id: string;
  packet_count: number;
  total_bytes: number;
  bytes_sent: number;
  bytes_received: number;
  baseline: DeviceProfile["baseline"];
}> {
  return requestJson(`/api/devices/${encodeURIComponent(deviceId)}/statistics`);
}

export function getDeviceAlerts(
  deviceId: string,
): Promise<{ device_id: string; alerts: Array<Record<string, unknown>> }> {
  return requestJson(`/api/devices/${encodeURIComponent(deviceId)}/alerts`);
}

export function getDeviceInsights(
  deviceId: string,
): Promise<{
  device_id: string;
  activity_status: string;
  baseline: DeviceProfile["baseline"];
  insights: DeviceInsight[];
  alerts: Array<Record<string, unknown>>;
}> {
  return requestJson(`/api/devices/${encodeURIComponent(deviceId)}/insights`);
}
