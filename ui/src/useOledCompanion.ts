import { useCallback, useEffect, useRef, useState } from "react";
import {
  getOledStatus,
  openOledSocket,
  sendOledButton,
  setOledInterfaceOptions,
  setOledExpression,
} from "./captureApi";
import type {
  OledButton,
  OledCompanionStatus,
  OledExpression,
  OledInterfaceOption,
  OledMenuAction,
  OledStatus,
} from "./captureApi";

type ConnectionState = "connecting" | "connected" | "disconnected";

interface OledButtonEvent {
  button: OledButton;
  sequence: number;
}

interface OledMenuActionEvent {
  action: OledMenuAction;
  sequence: number;
}

interface OledInterfaceSelectionEvent {
  interfaceId: string;
  name: string;
  sequence: number;
}

export interface OledCompanion {
  status: OledStatus | null;
  connectionState: ConnectionState;
  buttonEvent: OledButtonEvent | null;
  menuActionEvent: OledMenuActionEvent | null;
  interfaceSelectionEvent: OledInterfaceSelectionEvent | null;
  error: string | null;
  pressButton: (button: OledButton) => Promise<void>;
  setExpression: (expression: OledExpression) => Promise<void>;
  setInterfaceOptions: (
    interfaces: OledInterfaceOption[],
    selectedInterfaceId: string | null,
  ) => Promise<void>;
}

function messageError(error: unknown): string {
  return error instanceof Error ? error.message : "OLED backend request failed.";
}

function isOledStatus(value: unknown): value is OledStatus {
  return Boolean(
    value
    && typeof value === "object"
    && "connected" in value
    && typeof value.connected === "boolean"
    && "port" in value
    && typeof value.port === "string"
    && "expression" in value
    && typeof value.expression === "string",
  );
}

function isOledButton(value: unknown): value is OledButton {
  return value === "UP" || value === "DOWN" || value === "SELECT" || value === "BACK";
}

function isOledMenuAction(value: unknown): value is OledMenuAction {
  return value === "LIVE_MONITOR"
    || value === "SELECT_INTERFACE"
    || value === "NETWORK_STATUS"
    || value === "ALERT_SUMMARY"
    || value === "SYSTEM_INFO"
    || value === "INSPECT_INTERFACE"
    || value === "NETWORK_OVERVIEW"
    || value === "ALERTS"
    || value === "SETTINGS";
}

function isOledCompanionStatus(value: unknown): value is OledCompanionStatus {
  if (!value || typeof value !== "object" || !("state" in value)) return false;
  const states = ["CLEAR", "ANALYSING", "UNCERTAIN", "ALERT", "IDLE", "DISCONNECTED"];
  return states.includes(String(value.state))
    && "packets" in value
    && typeof value.packets === "number"
    && Number.isInteger(value.packets)
    && value.packets >= 0
    && "active_flows" in value
    && typeof value.active_flows === "number"
    && Number.isInteger(value.active_flows)
    && value.active_flows >= 0
    && "completed_flows" in value
    && typeof value.completed_flows === "number"
    && Number.isInteger(value.completed_flows)
    && value.completed_flows >= 0
    && "alerts" in value
    && typeof value.alerts === "number"
    && Number.isInteger(value.alerts)
    && value.alerts >= 0
    && "summary" in value
    && typeof value.summary === "string"
    && "expression" in value
    && typeof value.expression === "string";
}

export function useOledCompanion(): OledCompanion {
  const [status, setStatus] = useState<OledStatus | null>(null);
  const [connectionState, setConnectionState] = useState<ConnectionState>("connecting");
  const [buttonEvent, setButtonEvent] = useState<OledButtonEvent | null>(null);
  const [menuActionEvent, setMenuActionEvent] = useState<OledMenuActionEvent | null>(null);
  const [interfaceSelectionEvent, setInterfaceSelectionEvent] =
    useState<OledInterfaceSelectionEvent | null>(null);
  const [error, setError] = useState<string | null>(null);
  const sequence = useRef(0);

  useEffect(() => {
    let active = true;
    let socket: WebSocket | null = null;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
    let retryDelay = 500;

    getOledStatus()
      .then((nextStatus) => {
        if (active) setStatus(nextStatus);
      })
      .catch((statusError: unknown) => {
        if (active) setError(messageError(statusError));
      });

    const connect = () => {
      if (!active) return;
      try {
        socket = openOledSocket();
      } catch (socketError: unknown) {
        setConnectionState("disconnected");
        setError(messageError(socketError));
        reconnectTimer = setTimeout(connect, retryDelay);
        retryDelay = Math.min(retryDelay * 2, 10000);
        return;
      }

      socket.onopen = () => {
        retryDelay = 500;
        setConnectionState("connected");
      };
      socket.onmessage = (event: MessageEvent<string>) => {
        let message: unknown;
        try {
          message = JSON.parse(event.data);
        } catch {
          setError("The OLED bridge sent an invalid event.");
          return;
        }
        if (!message || typeof message !== "object" || !("type" in message)) return;
        if (message.type === "oled_status" && "status" in message && isOledStatus(message.status)) {
          setStatus(message.status);
          setError(null);
          return;
        }
        if (
          message.type === "companion_status"
          && "status" in message
          && isOledCompanionStatus(message.status)
        ) {
          const companionStatus = message.status;
          setStatus((current) => current
            ? { ...current, companion_status: companionStatus }
            : current);
          return;
        }
        if (
          message.type === "button"
          && "button" in message
          && isOledButton(message.button)
        ) {
          sequence.current += 1;
          setButtonEvent({
            button: message.button,
            sequence: sequence.current,
          });
          return;
        }
        if (
          message.type === "menu_action"
          && "action" in message
          && isOledMenuAction(message.action)
        ) {
          sequence.current += 1;
          setMenuActionEvent({
            action: message.action,
            sequence: sequence.current,
          });
          return;
        }
        if (
          message.type === "interface_selected"
          && "interface_id" in message
          && typeof message.interface_id === "string"
          && "name" in message
          && typeof message.name === "string"
        ) {
          sequence.current += 1;
          setInterfaceSelectionEvent({
            interfaceId: message.interface_id,
            name: message.name,
            sequence: sequence.current,
          });
        }
      };
      socket.onerror = () => socket?.close();
      socket.onclose = () => {
        if (!active) return;
        setConnectionState("disconnected");
        reconnectTimer = setTimeout(connect, retryDelay);
        retryDelay = Math.min(retryDelay * 2, 10000);
      };
    };

    connect();
    return () => {
      active = false;
      if (reconnectTimer) clearTimeout(reconnectTimer);
      socket?.close();
    };
  }, []);

  const sendExpression = useCallback(async (expression: OledExpression) => {
    try {
      setError(null);
      const response = await setOledExpression(expression);
      setStatus(response.status);
    } catch (requestError: unknown) {
      setError(messageError(requestError));
    }
  }, []);

  const pressButton = useCallback(async (button: OledButton) => {
    try {
      setError(null);
      await sendOledButton(button);
    } catch (requestError: unknown) {
      setError(messageError(requestError));
    }
  }, []);

  const updateInterfaceOptions = useCallback(async (
    interfaces: OledInterfaceOption[],
    selectedInterfaceId: string | null,
  ) => {
    try {
      setError(null);
      await setOledInterfaceOptions(interfaces, selectedInterfaceId);
    } catch (requestError: unknown) {
      setError(messageError(requestError));
    }
  }, []);

  return {
    status,
    connectionState,
    buttonEvent,
    menuActionEvent,
    interfaceSelectionEvent,
    error,
    pressButton,
    setExpression: sendExpression,
    setInterfaceOptions: updateInterfaceOptions,
  };
}
