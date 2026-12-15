import { act, renderHook } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { useCaptureSession } from "./useCaptureSession";

class MockWebSocket {
  static instances: MockWebSocket[] = [];

  onopen: ((event: Event) => void) | null = null;
  onmessage: ((event: MessageEvent<string>) => void) | null = null;
  onerror: ((event: Event) => void) | null = null;
  onclose: ((event: CloseEvent) => void) | null = null;
  closed = false;

  constructor(readonly url: string) {
    MockWebSocket.instances.push(this);
  }

  close() {
    this.closed = true;
    this.onclose?.(new CloseEvent("close"));
  }

  open() {
    this.onopen?.(new Event("open"));
  }

  disconnect() {
    this.onclose?.(new CloseEvent("close"));
  }

  sendMessage(data: string) {
    this.onmessage?.(new MessageEvent("message", { data }));
  }
}

const idleStatus = {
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
};

describe("capture session client", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    MockWebSocket.instances = [];
    vi.stubGlobal("WebSocket", MockWebSocket);
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      return {
        ok: true,
        json: async () => url.endsWith("/api/interfaces")
          ? { interfaces: [] }
          : idleStatus,
      };
    }));
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("reconnects to the live stream after a disconnect", async () => {
    const { result, unmount } = renderHook(() => useCaptureSession(vi.fn()));
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });

    expect(MockWebSocket.instances).toHaveLength(1);
    act(() => MockWebSocket.instances[0].open());
    expect(result.current.connectionState).toBe("connected");

    act(() => MockWebSocket.instances[0].disconnect());
    expect(result.current.connectionState).toBe("disconnected");

    await act(async () => {
      await vi.advanceTimersByTimeAsync(499);
    });
    expect(MockWebSocket.instances).toHaveLength(1);

    await act(async () => {
      await vi.advanceTimersByTimeAsync(1);
    });
    expect(MockWebSocket.instances).toHaveLength(2);
    unmount();
  });

  it("stays connected when initial API requests finish after the websocket opens", async () => {
    const pendingResponses: Array<(response: {
      ok: boolean;
      json: () => Promise<unknown>;
    }) => void> = [];
    vi.stubGlobal("fetch", vi.fn(() => new Promise((resolve) => {
      pendingResponses.push(resolve);
    })));

    const { result, unmount } = renderHook(() => useCaptureSession(vi.fn()));
    const socket = MockWebSocket.instances[0];
    act(() => socket.open());
    expect(result.current.connectionState).toBe("connected");

    await act(async () => {
      pendingResponses[0]({
        ok: true,
        json: async () => ({ interfaces: [] }),
      });
      pendingResponses[1]({
        ok: true,
        json: async () => idleStatus,
      });
      await Promise.resolve();
    });

    expect(result.current.connectionState).toBe("connected");
    unmount();
  });

  it("retains live packet and prediction updates from the service", async () => {
    const { result } = renderHook(() => useCaptureSession(vi.fn()));
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });
    const socket = MockWebSocket.instances[0];
    const updateMessage = JSON.stringify({
      type: "capture_update",
      status: {
        ...idleStatus,
        state: "RUNNING",
        session_id: "session-1",
        update_version: 1,
        packet_count: 3,
        latest_update: {
          packets: [{
            packet_number: 3,
            timestamp: "2026-11-25T21:31:23.793454",
            protocol: "UDP",
            size: 96,
          }],
          packet: { packet_number: 3, protocol: "UDP", size: 96 },
          prediction_event: {
            flow_id: 7,
            predicted_communication_type: "BROWSING",
            confidence: 0.67,
            insufficient_evidence: false,
            supporting_features: { packet_count: 3 },
          },
          summary: { total_packets: 3, total_bytes: 288 },
        },
      },
    });
    socket.sendMessage(updateMessage);
    socket.sendMessage(updateMessage);
    await act(async () => {
      await Promise.resolve();
    });

    expect(result.current.status?.state).toBe("RUNNING");
    expect(result.current.live.latestPacket?.packet_number).toBe(3);
    expect(result.current.live.packets).toHaveLength(1);
    expect(result.current.live.packets[0].packet_number).toBe(3);
    expect(result.current.live.predictionEvents[0].predicted_communication_type).toBe("BROWSING");
    expect(result.current.live.summary?.total_bytes).toBe(288);

    socket.sendMessage(JSON.stringify({
      type: "capture_update",
      status: { ...idleStatus, update_version: 2 },
    }));
    await act(async () => {
      await Promise.resolve();
    });
    expect(result.current.live.packets).toHaveLength(0);
  });

  it("freezes live traffic updates while captured packets are being analyzed", async () => {
    const { result } = renderHook(() => useCaptureSession(vi.fn()));
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });

    const socket = MockWebSocket.instances[0];
    act(() => socket.sendMessage(JSON.stringify({
      type: "capture_update",
      status: {
        ...idleStatus,
        state: "RUNNING",
        session_id: "session-1",
        update_version: 1,
        packet_count: 1,
        latest_update: {
          packet: { packet_number: 1, protocol: "UDP", size: 96 },
          packets: [{ packet_number: 1, protocol: "UDP", size: 96 }],
          summary: { total_packets: 1, total_bytes: 96 },
        },
      },
    })));
    expect(result.current.live.packets).toHaveLength(1);

    act(() => socket.sendMessage(JSON.stringify({
      type: "capture_update",
      status: {
        ...idleStatus,
        state: "PROCESSING",
        session_id: "session-1",
        update_version: 2,
        packet_count: 2,
        latest_update: {
          packet: { packet_number: 2, protocol: "UDP", size: 96 },
          packets: [{ packet_number: 2, protocol: "UDP", size: 96 }],
          summary: { total_packets: 2, total_bytes: 192 },
        },
      },
    })));

    expect(result.current.status?.state).toBe("PROCESSING");
    expect(result.current.status?.packet_count).toBe(2);
    expect(result.current.live.packets).toHaveLength(1);
    expect(result.current.live.latestPacket?.packet_number).toBe(1);
    expect(result.current.trafficRate.packetsPerSecond).toBe(0);
  });
});
