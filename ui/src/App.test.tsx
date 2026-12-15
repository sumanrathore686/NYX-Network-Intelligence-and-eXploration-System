import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import * as captureApi from "./captureApi";
import { loadCaptureExports } from "./data";
import type { CaptureExports } from "./types";

const {
  mockUseCaptureSession,
  mockUseOledCompanion,
  mockStartCapture,
  mockStopCapture,
  mockSetOledExpression,
  mockPressOledButton,
  mockSetOledInterfaceOptions,
} = vi.hoisted(() => ({
  mockUseCaptureSession: vi.fn(),
  mockUseOledCompanion: vi.fn(),
  mockStartCapture: vi.fn(),
  mockStopCapture: vi.fn(),
  mockSetOledExpression: vi.fn(),
  mockPressOledButton: vi.fn(),
  mockSetOledInterfaceOptions: vi.fn(),
}));

vi.mock("./data", () => ({
  loadCaptureExports: vi.fn(),
}));

vi.mock("./useCaptureSession", () => ({
  useCaptureSession: mockUseCaptureSession,
}));

vi.mock("./useOledCompanion", () => ({
  useOledCompanion: () => ({
    interfaceSelectionEvent: null,
    setInterfaceOptions: mockSetOledInterfaceOptions,
    ...mockUseOledCompanion(),
  }),
}));

vi.mock("./DevicesPage", () => ({
  default: () => <div data-testid="devices-page" />,
}));

vi.spyOn(captureApi, "getPacketInspection");
vi.spyOn(captureApi, "uploadPcap");

const features = {
  flow_id: 1,
  protocol: "UDP",
  source_ip: "192.168.29.182",
  source_port: 52288,
  destination_ip: "104.29.138.214",
  destination_port: 19335,
  packet_count: 2,
  total_bytes: 200,
  total_payload_bytes: 140,
  duration_seconds: 0.1,
  inbound_bytes: 80,
  outbound_bytes: 120,
  first_packet_timestamp: "2026-11-25T21:31:23.793454",
  last_packet_timestamp: "2026-11-25T21:31:23.893454",
};

const sampleExports: CaptureExports = {
  summary: {
    capture_start: "2026-11-25T21:31:23.000000",
    capture_end: "2026-11-25T21:31:24.000000",
    capture_wall_clock_duration_seconds: 1,
    capture_active_packet_observation_duration_seconds: 0.1,
    total_packets: 2,
    total_bytes: 200,
    active_flows: 0,
    completed_flows: 1,
    protocol_distribution: { UDP: 2 },
    prediction_event_distribution: { BROWSING: 2 },
    packet_accounting: {
      packets_captured: 2,
      packets_parsed: 2,
      packets_added_to_tracked_flows: 2,
      prediction_attempts: 2,
      successful_predictions: 2,
    },
    traffic_characteristics: {
      inbound_bytes: 80,
      outbound_bytes: 120,
      host_local_bytes: 0,
      other_bytes: 0,
    },
  },
  flows: [{
    flow_id: "1",
    protocol: "UDP",
    source_ip: "192.168.29.182",
    source_port: "52288",
    destination_ip: "104.29.138.214",
    destination_port: "19335",
    packet_count: "2",
    total_bytes: "200",
    first_packet_timestamp: features.first_packet_timestamp,
    last_packet_timestamp: features.last_packet_timestamp,
    duration_seconds: "0.1",
    active_packet_observation_duration_seconds: "0.1",
    inbound_bytes: "80",
    outbound_bytes: "120",
    other_bytes: "0",
  }],
  finalPredictions: [{
    flow_id: 1,
    protocol: "UDP",
    source: ["192.168.29.182", 52288],
    destination: ["104.29.138.214", 19335],
    canonical_endpoint_1: ["104.29.138.214", 19335],
    canonical_endpoint_2: ["192.168.29.182", 52288],
    predicted_communication_type: "BROWSING",
    confidence: 0.83,
    confidence_category: "High",
    classification_status: "classified",
    probabilities: { BROWSING: 0.43, STREAMING: 0.34, VOIP: 0.15, FT: 0.08 },
    insufficient_evidence: false,
    prediction_status: "success",
    supporting_features: features,
    supporting_evidence: ["A measurable packet rate was observed."],
    conflicting_evidence: [],
    observation_limitations: [],
  }],
  outcomes: [{
    capture_packet_index: 1,
    packet_number: 1,
    flow_id: 1,
    outcome: "predicted",
    predicted_communication_type: "BROWSING",
    confidence: 0.72,
    insufficient_evidence: false,
  }],
  intelligence: [{
    flow_id: 1,
    protocol: "UDP",
    source: ["192.168.29.182", 52288],
    destination: ["104.29.138.214", 19335],
    canonical_endpoint_1: ["104.29.138.214", 19335],
    canonical_endpoint_2: ["192.168.29.182", 52288],
    traffic_direction: "Outbound",
    predicted_communication_type: "BROWSING",
    confidence: 0.72,
    confidence_category: "Moderate",
    classification_status: "ambiguous",
    probabilities: { BROWSING: 0.43, STREAMING: 0.34, VOIP: 0.15, FT: 0.08 },
    insufficient_evidence: false,
    prediction_status: "success",
    supporting_features: features,
    supporting_evidence: ["A measurable packet rate was observed."],
    conflicting_evidence: [],
    observation_limitations: [],
  }],
  alerts: [],
};

describe("NYX snapshot interface", () => {
  beforeEach(() => {
    window.history.replaceState({}, "", "/");
    vi.mocked(captureApi.getPacketInspection).mockReset().mockResolvedValue({
      packet_number: 1,
      capture_packet_index: 1,
      timestamp: "2026-11-25T21:31:23.793454",
      relative_timestamp_seconds: 0,
      size: 96,
      captured_length: 96,
      frame_length: 96,
      protocol: "TCP",
      src_ip: "192.168.29.182",
      dst_ip: "104.29.138.214",
      src_port: 52288,
      dst_port: 443,
      traffic_direction: "Outbound",
      flow_id: 1,
      payload_length: 12,
      payload_kind: "readable_plaintext",
      payload_preview: {
        hex: "47 45 54 20 2f 78",
        ascii: "GET /x",
        preview_length: 6,
        truncated: true,
      },
      protocol_layers: [
        { name: "Ethernet", fields: { source_mac: "00:11:22:33:44:55" } },
        { name: "TCP", fields: { flags: "SA", source_port: 52288 } },
      ],
      application_metadata: {},
      outcome: null,
      prediction_event: null,
      flow: null,
    });
    vi.mocked(captureApi.uploadPcap).mockReset().mockResolvedValue({
      ...sampleExports,
      sourceType: "offline",
      captureId: "offline-capture",
      pcapExport: { available: true, file_size_bytes: 4096 },
    });
    vi.mocked(loadCaptureExports).mockResolvedValue(sampleExports);
    mockStartCapture.mockReset();
    mockStopCapture.mockReset();
    mockSetOledExpression.mockReset();
    mockPressOledButton.mockReset();
    mockSetOledInterfaceOptions.mockReset();
    mockUseOledCompanion.mockReturnValue({
      status: {
        connected: false,
        port: "COM12",
        baud_rate: 115200,
        expression: "SLEEPY",
        last_error: "Port not found",
        last_connected_at: null,
      },
      connectionState: "connected",
      buttonEvent: null,
      menuActionEvent: null,
      error: null,
      pressButton: mockPressOledButton,
      setExpression: mockSetOledExpression,
    });
    mockUseCaptureSession.mockReturnValue({
      interfaces: [{
        id: "test-interface",
        name: "Test Ethernet",
        description: "Test interface",
        status: "Up",
        available: true,
        addresses: ["192.0.2.10"],
      }],
      status: {
        state: "IDLE",
        session_id: null,
        interface: null,
        duration_seconds: 0,
        started_at: null,
        elapsed_seconds: 0,
        packet_count: 0,
        has_results: false,
        error: null,
        update_version: 0,
        latest_update: null,
      },
      live: {
        latestPacket: null,
        packets: [],
        flows: [],
        predictionEvents: [],
        alerts: [],
        summary: null,
      },
      trafficRate: {
        packetsPerSecond: 0,
        bytesPerSecond: 0,
        phase: "WAITING",
        secondsSinceLastPacket: null,
      },
      connectionState: "connected",
      error: null,
      start: mockStartCapture,
      stop: mockStopCapture,
    });
  });

  it("shows the Overview hero first and resets the initial scroll position", async () => {
    const scrollTo = vi.spyOn(window, "scrollTo").mockImplementation(() => {});

    try {
      render(<App />);
      await screen.findByRole("heading", { level: 1, name: "Overview" });

      expect(document.querySelector(".page-content")?.firstElementChild).toHaveClass("dream-hero");
      expect(scrollTo).toHaveBeenCalledWith(0, 0);
    } finally {
      scrollTo.mockRestore();
    }
  });

  it("navigates to packet outcomes and opens the evidence drawer", async () => {
    render(<App />);
    await screen.findByRole("heading", { level: 1, name: "Overview" });

    fireEvent.click(screen.getByRole("link", { name: /Packet explorer/ }));
    await screen.findByRole("heading", { level: 1, name: "Packet explorer" });

    fireEvent.click(screen.getByRole("row", { name: /#1 F-1/ }));
    const drawer = await screen.findByRole("dialog");
    expect(drawer).toBeInTheDocument();
    expect(within(drawer).getByText(/192\.168\.29\.182:52288/)).toBeInTheDocument();
    expect(within(drawer).getByText(/104\.29\.138\.214:19335/)).toBeInTheDocument();
    expect(await within(drawer).findByText("Ethernet")).toBeInTheDocument();
    expect(within(drawer).getAllByText("BROWSING").length).toBeGreaterThan(0);
    expect(within(drawer).getByText("43.0% model score")).toBeInTheDocument();
    fireEvent.click(within(drawer).getByRole("button", { name: "Reveal bounded payload preview" }));
    expect(within(drawer).getByText("GET /x")).toBeInTheDocument();
    fireEvent.click(within(drawer).getByRole("button", { name: "Open flow F-1 in Flow Explorer" }));
    expect(await screen.findByRole("heading", { level: 1, name: "Flow explorer" })).toBeInTheDocument();
  });

  it("imports a PCAP as a separate offline investigation", async () => {
    render(<App />);
    await screen.findByRole("heading", { level: 1, name: "Overview" });
    fireEvent.click(screen.getByRole("link", { name: "Live monitor" }));
    const file = new File(["pcap"], "offline-sample.pcap", { type: "application/vnd.tcpdump.pcap" });
    fireEvent.change(await screen.findByLabelText("PCAP file to import"), {
      target: { files: [file] },
    });
    fireEvent.click(screen.getByRole("button", { name: "Import and analyze" }));

    await screen.findByText(/Imported offline investigation/);
    expect(captureApi.uploadPcap).toHaveBeenCalledWith(file);
    expect(screen.getByRole("button", { name: "Download original PCAP" })).toBeInTheDocument();
  });

  it("renders every application view through the main navigation", async () => {
    render(<App />);
    await screen.findByRole("heading", { level: 1, name: "Overview" });

    for (const page of [
      "Live monitor",
      "Devices",
      "Packet explorer",
      "Flow explorer",
      "Intelligence",
      "Behavioural alerts",
      "Analytics",
      "Settings",
      "Overview",
    ]) {
      fireEvent.click(screen.getByRole("link", { name: page }));
      expect(await screen.findByRole("heading", { level: 1, name: page })).toBeInTheDocument();
    }
  });

  it("uses star accents instead of hearts for alert items", async () => {
    vi.mocked(loadCaptureExports).mockResolvedValueOnce({
      ...sampleExports,
      alerts: [{
        type: "UNUSUAL_BURST",
        severity: "LOW",
        description: "A brief traffic burst was observed.",
        evidence: "[]",
        timestamp: "2026-11-25T21:31:23.000000",
      }],
    });
    render(<App />);
    await screen.findByRole("heading", { level: 1, name: "Overview" });

    fireEvent.click(screen.getByRole("link", { name: /Behavioural alerts/ }));

    const alert = await screen.findByRole("article");
    expect(within(alert).getByText("✧")).toBeInTheDocument();
    expect(document.body).not.toHaveTextContent("♡");
  });

  it("exposes local presentation settings as accessible switches", async () => {
    render(<App />);
    await screen.findByRole("heading", { level: 1, name: "Overview" });
    fireEvent.click(screen.getByRole("link", { name: /Settings/ }));
    await screen.findByRole("heading", { level: 1, name: "Settings" });

    const ambience = screen.getByRole("switch", { name: "Cosmic ambience" });
    expect(ambience).toHaveAttribute("aria-checked", "true");
    fireEvent.click(ambience);
    await waitFor(() => expect(ambience).toHaveAttribute("aria-checked", "false"));
  });

  it("shows a disconnected OLED without blocking the dashboard and queues expression changes", async () => {
    render(<App />);
    await screen.findByRole("heading", { level: 1, name: "Overview" });

    expect(screen.getByText("OLED OFFLINE")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("link", { name: /Settings/ }));
    expect(await screen.findByText(/OLED unavailable; capture and analysis continue normally/i)).toBeInTheDocument();
    fireEvent.click(await screen.findByRole("button", { name: "Curious" }));
    expect(mockSetOledExpression).toHaveBeenCalledWith("CURIOUS");
    fireEvent.click(screen.getByRole("button", { name: "Love" }));
    expect(mockSetOledExpression).toHaveBeenCalledWith("LOVE");
    fireEvent.click(screen.getByRole("button", { name: "OLED down" }));
    expect(mockPressOledButton).toHaveBeenCalledWith("DOWN");
    fireEvent.click(screen.getByRole("button", { name: "OLED select" }));
    expect(mockPressOledButton).toHaveBeenCalledWith("SELECT");
  });

  it("starts a real capture through the selected backend interface", async () => {
    render(<App />);
    await screen.findByRole("heading", { level: 1, name: "Overview" });
    fireEvent.click(screen.getByRole("link", { name: "Live monitor" }));
    await screen.findByRole("heading", { level: 1, name: "Live monitor" });

    expect(screen.getByRole("option", { name: "Test Ethernet · Up" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Start capture/ }));

    expect(mockStartCapture).toHaveBeenCalledWith("test-interface", 0);
  });

  it("allows stopping an active capture when the live socket is disconnected", async () => {
    mockUseCaptureSession.mockReturnValue({
      interfaces: [{
        id: "test-interface",
        name: "Test Ethernet",
        description: "Test interface",
        status: "Up",
        available: true,
        addresses: ["192.0.2.10"],
      }],
      status: {
        state: "RUNNING",
        session_id: "capture-session",
        interface: null,
        duration_seconds: 0,
        started_at: null,
        elapsed_seconds: 1,
        packet_count: 12,
        has_results: false,
        error: null,
        update_version: 2,
        latest_update: null,
      },
      live: {
        latestPacket: null,
        packets: [],
        flows: [],
        predictionEvents: [],
        alerts: [],
        summary: null,
      },
      trafficRate: {
        packetsPerSecond: 0,
        bytesPerSecond: 0,
        phase: "WAITING",
        secondsSinceLastPacket: null,
      },
      connectionState: "disconnected",
      error: null,
      start: mockStartCapture,
      stop: mockStopCapture,
    });

    render(<App />);
    await screen.findByRole("heading", { level: 1, name: "Overview" });
    fireEvent.click(screen.getByRole("link", { name: "Live monitor" }));

    const stopButton = await screen.findByRole("button", { name: "Stop capture" });
    expect(stopButton).toBeEnabled();
    fireEvent.click(stopButton);

    expect(mockStopCapture).toHaveBeenCalledOnce();
  });

  it("explains that stopped packet intake can still be processing queued packets", async () => {
    mockUseCaptureSession.mockReturnValue({
      interfaces: [{
        id: "test-interface",
        name: "Test Ethernet",
        description: "Test interface",
        status: "Up",
        available: true,
        addresses: ["192.0.2.10"],
      }],
      status: {
        state: "PROCESSING",
        session_id: "capture-session",
        interface: null,
        duration_seconds: 0,
        started_at: null,
        elapsed_seconds: 1,
        packet_count: 12,
        has_results: false,
        error: null,
        update_version: 2,
        latest_update: null,
      },
      live: {
        latestPacket: null,
        packets: [],
        flows: [],
        predictionEvents: [],
        alerts: [],
        summary: null,
      },
      trafficRate: {
        packetsPerSecond: 0,
        bytesPerSecond: 0,
        phase: "WAITING",
        secondsSinceLastPacket: null,
      },
      connectionState: "connected",
      error: null,
      start: mockStartCapture,
      stop: mockStopCapture,
    });

    render(<App />);
    await screen.findByRole("heading", { level: 1, name: "Overview" });
    fireEvent.click(screen.getByRole("link", { name: "Live monitor" }));

    expect(await screen.findByText(
      "Capture source stopped. NYX is analyzing packets captured before Stop; no new packets are being collected.",
    )).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Stop capture" })).toBeDisabled();
  });

  it("shows a live packet list during capture", async () => {
    const packet = {
      packet_number: 12,
      timestamp: "2026-11-25T21:31:23.793454",
      protocol: "UDP",
      src_ip: "192.0.2.10",
      dst_ip: "198.51.100.20",
      src_port: 53000,
      dst_port: 443,
      size: 96,
    };
    mockUseCaptureSession.mockReturnValue({
      interfaces: [{
        id: "test-interface",
        name: "Test Ethernet",
        description: "Test interface",
        status: "Up",
        available: true,
        addresses: ["192.0.2.10"],
      }],
      status: {
        state: "RUNNING",
        session_id: "live-session",
        interface: null,
        duration_seconds: 0,
        started_at: "2026-11-25T21:31:23.000000",
        elapsed_seconds: 1,
        packet_count: 12,
        has_results: false,
        error: null,
        update_version: 1,
        latest_update: null,
      },
      live: {
        latestPacket: packet,
        packets: [packet],
        flows: [],
        predictionEvents: [],
        alerts: [],
        summary: null,
      },
      connectionState: "connected",
      error: null,
      start: mockStartCapture,
      stop: mockStopCapture,
    });

    render(<App />);
    await screen.findByRole("heading", { level: 1, name: "Overview" });
    fireEvent.click(screen.getByRole("link", { name: "Live monitor" }));

    const packetTable = await screen.findByRole("table", { name: "Live captured packets" });
    expect(within(packetTable).getByText("#12")).toBeInTheDocument();
    expect(within(packetTable).getByText("192.0.2.10:53000")).toBeInTheDocument();
    expect(within(packetTable).getByText("198.51.100.20:443")).toBeInTheDocument();
    expect(within(packetTable).getByText("96 B")).toBeInTheDocument();
  });

  it("keeps OLED menu actions from changing the current website page", async () => {
    mockUseOledCompanion.mockReturnValue({
      status: {
        connected: true,
        port: "COM12",
        baud_rate: 115200,
        expression: "CURIOUS",
        last_error: null,
        last_connected_at: null,
        display_state: "UNCERTAIN",
        companion_status: {
          state: "UNCERTAIN",
          packets: 12,
          active_flows: 1,
          completed_flows: 2,
          alerts: 0,
          summary: "LOW EVIDENCE",
          expression: "CURIOUS",
        },
      },
      connectionState: "connected",
      buttonEvent: null,
      menuActionEvent: { action: "ALERTS", sequence: 1 },
      error: null,
      pressButton: mockPressOledButton,
      setExpression: mockSetOledExpression,
    });
    render(<App />);

    expect(await screen.findByRole("heading", { level: 1, name: "Overview" }))
      .toBeInTheDocument();
    fireEvent.click(screen.getByRole("link", { name: /Settings/ }));
    await screen.findByRole("heading", { level: 1, name: "Settings" });
    expect(screen.getByText("UNCERTAIN · LOW EVIDENCE")).toBeInTheDocument();
  });

  it("keeps OLED navigation controls on the current website page", async () => {
    window.history.replaceState({}, "", "/#settings");
    mockUseOledCompanion.mockReturnValue({
      status: null,
      connectionState: "connected",
      buttonEvent: { button: "DOWN", sequence: 1 },
      menuActionEvent: null,
      error: null,
      pressButton: mockPressOledButton,
      setExpression: mockSetOledExpression,
    });
    const { rerender } = render(<App />);

    await screen.findByRole("heading", { level: 1, name: "Settings" });
    expect(screen.getByRole("listitem", { name: "Select interface" }))
      .toHaveAttribute("aria-current", "true");
    fireEvent.click(screen.getByRole("button", { name: "OLED up" }));
    fireEvent.click(screen.getByRole("button", { name: "OLED down" }));
    fireEvent.click(screen.getByRole("button", { name: "OLED select" }));
    fireEvent.click(screen.getByRole("button", { name: "OLED back" }));
    expect(mockPressOledButton.mock.calls).toEqual([
      ["UP"],
      ["DOWN"],
      ["SELECT"],
      ["BACK"],
    ]);

    mockUseOledCompanion.mockReturnValue({
      status: null,
      connectionState: "connected",
      buttonEvent: { button: "SELECT", sequence: 2 },
      menuActionEvent: { action: "SELECT_INTERFACE", sequence: 1 },
      error: null,
      pressButton: mockPressOledButton,
      setExpression: mockSetOledExpression,
    });
    rerender(<App />);

    expect(screen.getByRole("heading", { level: 1, name: "Settings" }))
      .toBeInTheDocument();
    expect(window.location.hash).toBe("#settings");
  });

  it("applies an OLED interface selection without navigating the website", async () => {
    window.history.replaceState({}, "", "/#settings");
    const currentCapture = mockUseCaptureSession.mock.results[0].value;
    mockUseCaptureSession.mockReturnValue({
      ...currentCapture,
      interfaces: [
        ...currentCapture.interfaces,
        {
          id: "wifi-interface",
          name: "Test Wi-Fi",
          description: "Wireless test interface",
          status: "Up",
          available: true,
          addresses: ["192.0.2.11"],
        },
      ],
    });
    mockUseOledCompanion.mockReturnValue({
      status: {
        connected: true,
        port: "COM12",
        baud_rate: 115200,
        expression: "CURIOUS",
        last_error: null,
        last_connected_at: null,
      },
      connectionState: "connected",
      buttonEvent: null,
      menuActionEvent: null,
      interfaceSelectionEvent: {
        interfaceId: "wifi-interface",
        name: "Test Wi-Fi",
        sequence: 1,
      },
      error: null,
      pressButton: mockPressOledButton,
      setExpression: mockSetOledExpression,
    });

    render(<App />);
    await screen.findByRole("heading", { level: 1, name: "Settings" });
    expect(await screen.findByText("Test Wi-Fi selected for the next capture.")).toBeInTheDocument();
    expect(window.location.hash).toBe("#settings");

    await waitFor(() => {
      const calls = mockSetOledInterfaceOptions.mock.calls;
      expect(calls[calls.length - 1]).toEqual([
        [
          { id: "test-interface", name: "Test Ethernet" },
          { id: "wifi-interface", name: "Test Wi-Fi" },
        ],
        "wifi-interface",
      ]);
    });

    fireEvent.click(screen.getByRole("link", { name: "Live monitor" }));
    const interfacePicker = await screen.findByRole("combobox", { name: "Network interface" });
    expect(interfacePicker).toHaveValue("wifi-interface");
  });
});
