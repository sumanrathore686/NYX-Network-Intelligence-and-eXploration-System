import { useCallback, useEffect, useRef, useState } from "react";
import {
  emptyCaptureLiveData,
  getCaptureInterfaces,
  getCaptureResults,
  getCaptureStatus,
  openCaptureSocket,
  startCapture,
  stopCapture,
} from "./captureApi";
import type {
  CaptureInterface,
  CaptureLiveData,
  CaptureLivePacket,
  CaptureStatus,
} from "./captureApi";
import type { CaptureExports } from "./types";

type ConnectionState = "connecting" | "connected" | "disconnected" | "unavailable";

export interface CaptureSession {
  interfaces: CaptureInterface[];
  status: CaptureStatus | null;
  live: CaptureLiveData;
  connectionState: ConnectionState;
  trafficRate: {
    packetsPerSecond: number;
    bytesPerSecond: number;
    phase: "WAITING" | "BURST" | "ACTIVE" | "PAUSE";
    secondsSinceLastPacket: number | null;
  };
  error: string | null;
  start: (interfaceId: string, durationSeconds: number) => Promise<void>;
  stop: () => Promise<void>;
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : "The capture service request failed.";
}

function packetKey(packet: CaptureLivePacket): string {
  if (typeof packet.packet_number === "number") return `packet-${packet.packet_number}`;
  return JSON.stringify(packet);
}

interface RateSample {
  receivedAt: number;
  packetCount: number;
  byteCount: number;
}

function calculateTrafficRate(samples: RateSample[], now: number) {
  const recent = samples.filter((sample) => now - sample.receivedAt <= 5000);
  const latest = samples[samples.length - 1];
  if (!latest) {
    return {
      packetsPerSecond: 0,
      bytesPerSecond: 0,
      phase: "WAITING" as const,
      secondsSinceLastPacket: null,
    };
  }
  const secondsSinceLastPacket = Math.max(0, (now - latest.receivedAt) / 1000);
  if (recent.length === 0) {
    return {
      packetsPerSecond: 0,
      bytesPerSecond: 0,
      phase: "PAUSE" as const,
      secondsSinceLastPacket: Math.floor(secondsSinceLastPacket),
    };
  }
  const sampleWindowSeconds = Math.min(
    5,
    Math.max(0.25, (now - recent[0].receivedAt) / 1000),
  );
  const packetCount = recent.reduce((sum, sample) => sum + sample.packetCount, 0);
  const byteCount = recent.reduce((sum, sample) => sum + sample.byteCount, 0);
  return {
    packetsPerSecond: packetCount / sampleWindowSeconds,
    bytesPerSecond: byteCount / sampleWindowSeconds,
    phase: secondsSinceLastPacket >= 2
      ? "PAUSE" as const
      : latest.packetCount > 1
        ? "BURST" as const
        : "ACTIVE" as const,
    secondsSinceLastPacket: Math.floor(secondsSinceLastPacket),
  };
}

function mergeUpdate(current: CaptureLiveData, update: NonNullable<CaptureStatus["latest_update"]>): CaptureLiveData {
  const incomingPackets = update.packets ?? (update.packet ? [update.packet] : []);
  const knownPacketKeys = new Set(current.packets.map(packetKey));
  const addedPacketKeys = new Set<string>();
  const packets = [
    ...[...incomingPackets].reverse().filter((packet) => {
      const key = packetKey(packet);
      if (knownPacketKeys.has(key) || addedPacketKeys.has(key)) return false;
      addedPacketKeys.add(key);
      return true;
    }),
    ...current.packets,
  ].slice(0, 100);
  const flows = update.flow
    ? [
        update.flow,
        ...current.flows.filter((flow) => flow.flow_id !== update.flow?.flow_id),
      ].slice(0, 100)
    : current.flows;
  const predictionEvents = update.prediction_event
    ? [
        update.prediction_event,
        ...current.predictionEvents.filter((event) =>
          event.flow_id !== update.prediction_event?.flow_id
          || event.supporting_features?.packet_count
            !== update.prediction_event?.supporting_features?.packet_count,
        ),
      ].slice(0, 100)
    : current.predictionEvents;
  const alerts = update.alerts?.length
    ? [...update.alerts, ...current.alerts].slice(0, 100)
    : current.alerts;

  return {
    latestPacket: update.packet ?? current.latestPacket,
    packets,
    flows,
    predictionEvents,
    alerts,
    summary: update.summary ?? current.summary,
  };
}

export function useCaptureSession(onCompleted: (results: CaptureExports) => void): CaptureSession {
  const [interfaces, setInterfaces] = useState<CaptureInterface[]>([]);
  const [status, setStatus] = useState<CaptureStatus | null>(null);
  const [live, setLive] = useState<CaptureLiveData>(emptyCaptureLiveData);
  const [connectionState, setConnectionState] = useState<ConnectionState>("connecting");
  const [error, setError] = useState<string | null>(null);
  const completedCallback = useRef(onCompleted);
  const resultsSessionId = useRef<string | null>(null);
  const activeSessionId = useRef<string | null>(null);
  const appliedUpdateVersion = useRef<number | null>(null);
  const seenPacketKeys = useRef(new Set<string>());
  const rateSamples = useRef<RateSample[]>([]);
  const [trafficRate, setTrafficRate] = useState(() => calculateTrafficRate([], performance.now()));

  useEffect(() => {
    completedCallback.current = onCompleted;
  }, [onCompleted]);

  const applyStatus = useCallback((nextStatus: CaptureStatus) => {
    if (!nextStatus.session_id && activeSessionId.current !== null) {
      activeSessionId.current = null;
      appliedUpdateVersion.current = null;
      seenPacketKeys.current.clear();
      rateSamples.current = [];
      setTrafficRate(calculateTrafficRate([], performance.now()));
      setLive(emptyCaptureLiveData());
    } else if (nextStatus.session_id && nextStatus.session_id !== activeSessionId.current) {
      activeSessionId.current = nextStatus.session_id;
      appliedUpdateVersion.current = null;
      seenPacketKeys.current.clear();
      rateSamples.current = [];
      setTrafficRate(calculateTrafficRate([], performance.now()));
      setLive(emptyCaptureLiveData());
    }
    setStatus(nextStatus);
    if (
      nextStatus.has_results
      && nextStatus.session_id
      && nextStatus.session_id !== resultsSessionId.current
    ) {
      resultsSessionId.current = nextStatus.session_id;
      void getCaptureResults()
        .then((results) => completedCallback.current(results))
        .catch((resultError: unknown) => {
          resultsSessionId.current = null;
          setError(errorMessage(resultError));
        });
    }
  }, []);

  useEffect(() => {
    const timer = setInterval(() => {
      const now = performance.now();
      rateSamples.current = rateSamples.current.filter(
        (sample) => now - sample.receivedAt <= 5000,
      );
      setTrafficRate(calculateTrafficRate(rateSamples.current, now));
    }, 1000);
    return () => clearInterval(timer);
  }, []);

  useEffect(() => {
    let active = true;
    let socket: WebSocket | null = null;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
    let retryDelay = 500;

    Promise.all([getCaptureInterfaces(), getCaptureStatus()])
      .then(([interfaceResponse, initialStatus]) => {
        if (!active) return;
        setInterfaces(interfaceResponse.interfaces);
        applyStatus(initialStatus);
      })
      .catch((requestError: unknown) => {
        if (!active) return;
        setConnectionState("unavailable");
        setError(errorMessage(requestError));
      });

    const connect = () => {
      if (!active) return;
      try {
        socket = openCaptureSocket();
      } catch (socketError: unknown) {
        setConnectionState("disconnected");
        setError(errorMessage(socketError));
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
          setError("The capture service sent an invalid live update.");
          return;
        }
        if (
          !message
          || typeof message !== "object"
          || !("status" in message)
          || !message.status
          || typeof message.status !== "object"
        ) return;
        const nextStatus = message.status as CaptureStatus;
        applyStatus(nextStatus);
        if (nextStatus.state === "PROCESSING") {
          appliedUpdateVersion.current = nextStatus.update_version;
          rateSamples.current = [];
          setTrafficRate(calculateTrafficRate([], performance.now()));
          setError(null);
          return;
        }
        if (
          nextStatus.latest_update
          && appliedUpdateVersion.current !== nextStatus.update_version
        ) {
          appliedUpdateVersion.current = nextStatus.update_version;
          const packetUpdate = nextStatus.latest_update;
          const incomingPackets = packetUpdate.packets ?? (
            packetUpdate.packet ? [packetUpdate.packet] : []
          );
          const freshPackets = incomingPackets.filter((packet) => {
            const key = packetKey(packet);
            if (seenPacketKeys.current.has(key)) return false;
            seenPacketKeys.current.add(key);
            return true;
          });
          if (seenPacketKeys.current.size > 2000) {
            const retained = Array.from(seenPacketKeys.current).slice(-1000);
            seenPacketKeys.current = new Set(retained);
          }
          if (
            freshPackets.length > 0
            && ["STARTING", "RUNNING", "STOPPING"].includes(nextStatus.state)
          ) {
            rateSamples.current.push({
              receivedAt: performance.now(),
              packetCount: freshPackets.length,
              byteCount: freshPackets.reduce(
                (sum, packet) => sum + (typeof packet.size === "number" ? packet.size : 0),
                0,
              ),
            });
          }
          const now = performance.now();
          rateSamples.current = rateSamples.current.filter(
            (sample) => now - sample.receivedAt <= 5000,
          );
          setTrafficRate(calculateTrafficRate(rateSamples.current, now));
          setLive((current) => mergeUpdate(current, nextStatus.latest_update!));
        }
        if (nextStatus.state === "ERROR" && nextStatus.error) {
          setError(`${nextStatus.error.type}: ${nextStatus.error.message}`);
        } else if (nextStatus.state !== "ERROR") {
          setError(null);
        }
      };
      socket.onerror = () => {
        socket?.close();
      };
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
  }, [applyStatus]);

  const start = useCallback(async (interfaceId: string, durationSeconds: number) => {
    try {
      setError(null);
      applyStatus(await startCapture(interfaceId, durationSeconds));
    } catch (requestError: unknown) {
      setError(errorMessage(requestError));
    }
  }, [applyStatus]);

  const stop = useCallback(async () => {
    try {
      setError(null);
      applyStatus(await stopCapture());
    } catch (requestError: unknown) {
      setError(errorMessage(requestError));
    }
  }, [applyStatus]);

  return { interfaces, status, live, connectionState, trafficRate, error, start, stop };
}
