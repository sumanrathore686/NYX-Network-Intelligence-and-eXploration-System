import { act, renderHook } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { useOledCompanion } from "./useOledCompanion";

class MockWebSocket {
  static instances: MockWebSocket[] = [];

  onopen: ((event: Event) => void) | null = null;
  onmessage: ((event: MessageEvent<string>) => void) | null = null;
  onerror: ((event: Event) => void) | null = null;
  onclose: ((event: CloseEvent) => void) | null = null;

  constructor(readonly url: string) {
    MockWebSocket.instances.push(this);
  }

  close() {
    this.onclose?.(new CloseEvent("close"));
  }

  open() {
    this.onopen?.(new Event("open"));
  }

  sendMessage(data: unknown) {
    this.onmessage?.(new MessageEvent("message", { data: JSON.stringify(data) }));
  }
}

const oledStatus = {
  connected: false,
  port: "COM12",
  baud_rate: 115200,
  expression: "SLEEPY",
  last_error: "port unavailable",
  last_connected_at: null,
};

describe("OLED companion client", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    MockWebSocket.instances = [];
    vi.stubGlobal("WebSocket", MockWebSocket);
    vi.stubGlobal("fetch", vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => ({
      ok: true,
      json: async () => init?.method === "POST"
        ? { queued: true, status: { ...oledStatus, expression: "HAPPY" } }
        : oledStatus,
    })));
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("receives OLED status and navigation events and sends expression commands", async () => {
    const { result, unmount } = renderHook(() => useOledCompanion());
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });

    expect(result.current.status?.port).toBe("COM12");
    const socket = MockWebSocket.instances[0];
    expect(socket.url).toContain("/api/ws/oled");
    act(() => socket.open());
    socket.sendMessage({
      type: "oled_status",
      status: { ...oledStatus, connected: true, last_error: null },
    });
    socket.sendMessage({ type: "button", button: "SELECT", source: "oled" });
    socket.sendMessage({
      type: "companion_status",
      status: {
        state: "UNCERTAIN",
        packets: 12,
        active_flows: 1,
        completed_flows: 2,
        alerts: 0,
        summary: "LOW EVIDENCE",
        expression: "CURIOUS",
      },
    });
    socket.sendMessage({
      type: "menu_action",
      action: "ALERTS",
      source: "oled",
    });
    socket.sendMessage({
      type: "menu_action",
      action: "LIVE_MONITOR",
      source: "oled",
    });
    socket.sendMessage({
      type: "interface_selected",
      interface_id: "wifi-id",
      name: "Wi-Fi",
      source: "oled",
    });

    await act(async () => {
      await Promise.resolve();
    });
    expect(result.current.status?.connected).toBe(true);
    expect(result.current.buttonEvent?.button).toBe("SELECT");
    expect(result.current.status?.companion_status?.state).toBe("UNCERTAIN");
    expect(result.current.menuActionEvent?.action).toBe("LIVE_MONITOR");
    expect(result.current.interfaceSelectionEvent).toEqual({
      interfaceId: "wifi-id",
      name: "Wi-Fi",
      sequence: 4,
    });

    await act(async () => {
      await result.current.setExpression("HAPPY");
    });
    expect(result.current.status?.expression).toBe("HAPPY");
    expect(fetch).toHaveBeenCalledWith(
      "http://127.0.0.1:8000/api/oled/expression",
      expect.objectContaining({ method: "POST" }),
    );
    await act(async () => {
      await result.current.setInterfaceOptions(
        [{ id: "wifi-id", name: "Wi-Fi" }],
        "wifi-id",
      );
    });
    expect(fetch).toHaveBeenCalledWith(
      "http://127.0.0.1:8000/api/oled/interfaces",
      expect.objectContaining({
        method: "POST",
        body: JSON.stringify({
          interfaces: [{ id: "wifi-id", name: "Wi-Fi" }],
          selected_interface_id: "wifi-id",
        }),
      }),
    );
    unmount();
  });

  it("reconnects the OLED event stream after a disconnect", async () => {
    const { result, unmount } = renderHook(() => useOledCompanion());
    const first = MockWebSocket.instances[0];
    act(() => first.open());
    act(() => first.close());
    expect(result.current.connectionState).toBe("disconnected");

    await act(async () => {
      await vi.advanceTimersByTimeAsync(500);
    });
    expect(MockWebSocket.instances).toHaveLength(2);
    unmount();
  });

  it("sends laptop navigation buttons to the OLED menu endpoint", async () => {
    const { result, unmount } = renderHook(() => useOledCompanion());

    await act(async () => {
      await result.current.pressButton("DOWN");
    });

    expect(fetch).toHaveBeenCalledWith(
      "http://127.0.0.1:8000/api/oled/button",
      expect.objectContaining({
        method: "POST",
        body: JSON.stringify({ button: "DOWN" }),
      }),
    );
    unmount();
  });
});
