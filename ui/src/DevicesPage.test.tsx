import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import DevicesPage from "./DevicesPage";
import type {
  DeviceInventoryResponse,
  DeviceProfile,
} from "./devicesApi";

const { mockGetDevices, mockGetDevice } = vi.hoisted(() => ({
  mockGetDevices: vi.fn(),
  mockGetDevice: vi.fn(),
}));

vi.mock("./devicesApi", () => ({
  getDevices: mockGetDevices,
  getDevice: mockGetDevice,
}));

const device: DeviceProfile = {
  device_id: "mac:02:00:00:00:00:12",
  identifier: "MAC observed · 02:00:00:00:00:12",
  scope: "local_network_endpoint",
  identification_status: "partially_identified",
  ip_addresses: ["192.168.10.12"],
  mac_addresses: ["02:00:00:00:00:12"],
  first_seen: "2026-12-01T10:00:00",
  last_seen: "2026-12-01T10:01:00",
  packet_count: 12,
  total_bytes: 4096,
  bytes_sent: 3000,
  bytes_received: 1096,
  average_packet_size: 341.3,
  observed_packet_rate_per_second: 0.2,
  destination_count: 1,
  observed_flow_count: 2,
  active_flow_count: 1,
  completed_flow_count: 1,
  activity_status: "insufficient_history",
  presence_status: "not_observed_live",
  capture_count: 1,
  destinations: [{
    ip: "203.0.113.8",
    scope: "outside_observed_local_network",
    hostname: null,
    packet_count: 12,
    bytes: 4096,
    ports: [443],
    protocols: { TCP: 12 },
    services: { HTTPS: 12 },
    first_seen: "2026-12-01T10:00:00",
    last_seen: "2026-12-01T10:01:00",
  }],
  activity: [{
    bucket_start: "2026-12-01T10:00:00",
    first_seen: "2026-12-01T10:00:00",
    last_seen: "2026-12-01T10:01:00",
    packet_count: 12,
    total_bytes: 4096,
    bytes_sent: 3000,
    bytes_received: 1096,
    destinations: ["203.0.113.8"],
    protocol_distribution: { TCP: 12 },
    service_distribution: { HTTPS: 12 },
    prediction_events: [],
    alerts: [],
    capture_id: 1,
  }],
  protocol_distribution: { TCP: 12 },
  service_distribution: { HTTPS: 12 },
  communication_type_distribution: { BROWSING: 1 },
  prediction_events: [{
    flow_id: 1,
    predicted_communication_type: "BROWSING",
    confidence: 0.72,
    insufficient_evidence: false,
  }],
  alerts: [],
  baseline: {
    status: "insufficient_history",
    sample_count: 1,
    minimum_samples: 3,
    average_packets_per_capture: 12,
    average_bytes_per_capture: 4096,
    average_destinations_per_capture: 1,
    average_packet_rate_per_second: 0.2,
  },
  insights: [{
    device_id: "mac:02:00:00:00:00:12",
    status: "insufficient_history",
    what_changed: "A reliable historical baseline is not available yet.",
    observed: "1 prior capture session; 3 are required.",
    why_flagged: "There are too few prior observations for comparison.",
    occurred_at: "2026-12-01T10:01:00",
    severity: "info",
    confidence: "limited",
    limitations: ["This is an observation, not a security finding."],
  }],
};

const inventory: DeviceInventoryResponse = {
  summary: {
    total_observed_devices: 1,
    currently_active_devices: 0,
    changed_activity_devices: 0,
    unusual_activity_devices: 0,
    total_device_bytes: 4096,
    most_active_device: {
      device_id: device.device_id,
      identifier: device.identifier,
      total_bytes: device.total_bytes,
    },
    recently_discovered_devices: [{
      device_id: device.device_id,
      identifier: device.identifier,
      first_seen: device.first_seen!,
    }],
    traffic_total_note: "Endpoint observations can count local traffic per endpoint.",
  },
  devices: [{
    device_id: device.device_id,
    identifier: device.identifier,
    scope: device.scope,
    identification_status: device.identification_status,
    ip_addresses: device.ip_addresses,
    mac_addresses: device.mac_addresses,
    first_seen: device.first_seen,
    last_seen: device.last_seen,
    packet_count: device.packet_count,
    total_bytes: device.total_bytes,
    bytes_sent: device.bytes_sent,
    bytes_received: device.bytes_received,
    average_packet_size: device.average_packet_size,
    observed_packet_rate_per_second: device.observed_packet_rate_per_second,
    destination_count: device.destination_count,
    observed_flow_count: device.observed_flow_count,
    active_flow_count: device.active_flow_count,
    completed_flow_count: device.completed_flow_count,
    activity_status: device.activity_status,
    presence_status: device.presence_status,
    capture_count: device.capture_count,
  }],
};

describe("Devices page", () => {
  beforeEach(() => {
    mockGetDevices.mockReset().mockResolvedValue(inventory);
    mockGetDevice.mockReset().mockResolvedValue(device);
  });

  it("shows loading and empty states without inventing devices", async () => {
    let resolveInventory: ((value: DeviceInventoryResponse) => void) | undefined;
    mockGetDevices.mockReturnValueOnce(new Promise((resolve) => {
      resolveInventory = resolve;
    }));
    render(<DevicesPage />);

    expect(screen.getByRole("status")).toHaveTextContent("Reading observed device records");
    resolveInventory?.({
      ...inventory,
      devices: [],
      summary: {
        ...inventory.summary,
        total_observed_devices: 0,
        currently_active_devices: 0,
        total_device_bytes: 0,
        most_active_device: null,
        recently_discovered_devices: [],
      },
    });

    expect(await screen.findByText("No devices observed yet")).toBeInTheDocument();
    expect(screen.queryByText(device.identifier)).not.toBeInTheDocument();
  });

  it("filters inventory and loads the selected device detail", async () => {
    render(<DevicesPage />);
    expect(await screen.findByText("RECENTLY DISCOVERED")).toBeInTheDocument();
    const selectDevice = await screen.findByRole("button", {
      name: `Select device ${device.identifier}`,
    });
    expect(selectDevice).toBeInTheDocument();

    fireEvent.change(screen.getByRole("searchbox", { name: "Search observed identifiers" }), {
      target: { value: "not-a-device" },
    });
    expect(screen.getByText("No matching devices")).toBeInTheDocument();

    fireEvent.change(screen.getByRole("searchbox", { name: "Search observed identifiers" }), {
      target: { value: "192.168.10.12" },
    });
    fireEvent.click(await screen.findByRole("button", {
      name: `Select device ${device.identifier}`,
    }));

    expect(await screen.findByText("COMMUNICATION DESTINATIONS")).toBeInTheDocument();
    expect(screen.getByText("203.0.113.8")).toBeInTheDocument();
    expect(screen.getByText(/no device model or owner is inferred/i)).toBeInTheDocument();
    expect(mockGetDevice).toHaveBeenCalledWith(device.device_id);
  });

  it("shows backend errors and provides a retry action", async () => {
    mockGetDevices.mockRejectedValueOnce(new Error("Device API unavailable"));
    render(<DevicesPage />);

    expect(await screen.findByRole("alert")).toHaveTextContent("Device API unavailable");
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(mockGetDevices).toHaveBeenCalledTimes(2));
    expect(await screen.findByRole("button", {
      name: `Select device ${device.identifier}`,
    })).toBeInTheDocument();
  });
});
