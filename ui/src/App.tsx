import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { ReactNode } from "react";
import DevicesPage from "./DevicesPage";
import { loadCaptureExports } from "./data";
import {
  downloadCapturePcap,
  getPacketInspection,
  uploadPcap,
} from "./captureApi";
import type { CaptureLivePacket, PacketInspection } from "./captureApi";
import { useCaptureSession } from "./useCaptureSession";
import type { CaptureSession } from "./useCaptureSession";
import { useOledCompanion } from "./useOledCompanion";
import type { OledExpression, OledMenuAction } from "./captureApi";
import type {
  CaptureExports,
  Endpoint,
  FinalFlowPrediction,
  FlowCsvRow,
  FlowFeatures,
  IntelligenceEvent,
  PredictionOutcome,
} from "./types";
import "./App.css";

type PageId =
  | "overview"
  | "devices"
  | "monitor"
  | "packets"
  | "flows"
  | "intelligence"
  | "alerts"
  | "analytics"
  | "settings";

type Selection =
  | { kind: "packet"; packetIndex: number; event?: IntelligenceEvent; outcome?: PredictionOutcome }
  | { kind: "flow"; flow: FlowCsvRow; prediction?: FinalFlowPrediction }
  | null;

const navigation: Array<{ id: PageId; label: string; glyph: string }> = [
  { id: "overview", label: "Overview", glyph: "✦" },
  { id: "devices", label: "Devices", glyph: "◉" },
  { id: "monitor", label: "Live monitor", glyph: "◉" },
  { id: "packets", label: "Packet explorer", glyph: "▦" },
  { id: "flows", label: "Flow explorer", glyph: "⌁" },
  { id: "intelligence", label: "Intelligence", glyph: "✧" },
  { id: "alerts", label: "Behavioural alerts", glyph: "✧" },
  { id: "analytics", label: "Analytics", glyph: "◒" },
  { id: "settings", label: "Settings", glyph: "⚙" },
];

const oledMenuItems: Array<{ action: OledMenuAction; label: string }> = [
  { action: "LIVE_MONITOR", label: "Live monitor" },
  { action: "SELECT_INTERFACE", label: "Select interface" },
  { action: "NETWORK_STATUS", label: "Network status" },
  { action: "ALERT_SUMMARY", label: "Alert summary" },
  { action: "SYSTEM_INFO", label: "System info" },
];

const chartColors = ["#ff8ed2", "#84f4ee", "#d0a6ff", "#ffbdad", "#83cfff"];

function pageFromHash(): PageId {
  const hash = window.location.hash.slice(1);
  return navigation.some((item) => item.id === hash) ? (hash as PageId) : "overview";
}

function numberValue(value: unknown): number {
  if (typeof value === "number") return Number.isFinite(value) ? value : 0;
  if (typeof value === "string") {
    const parsed = Number(value);
    return Number.isFinite(parsed) ? parsed : 0;
  }
  return 0;
}

function formatNumber(value: unknown): string {
  return new Intl.NumberFormat("en-US").format(numberValue(value));
}

function formatBytes(value: unknown): string {
  const bytes = numberValue(value);
  if (bytes < 1024) return `${formatNumber(bytes)} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let amount = bytes / 1024;
  let unitIndex = 0;
  while (amount >= 1024 && unitIndex < units.length - 1) {
    amount /= 1024;
    unitIndex += 1;
  }
  return `${amount.toFixed(amount < 10 ? 2 : 1)} ${units[unitIndex]}`;
}

function formatDuration(value: unknown): string {
  const seconds = numberValue(value);
  if (seconds < 1) return `${(seconds * 1000).toFixed(0)} ms`;
  if (seconds < 60) return `${seconds.toFixed(2)} s`;
  const minutes = Math.floor(seconds / 60);
  return `${minutes}m ${(seconds - minutes * 60).toFixed(0)}s`;
}

function formatTimestamp(value?: string): string {
  if (!value) return "Not recorded";
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return value;
  return parsed.toLocaleString([], {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function endpointText(endpoint?: Endpoint): string {
  if (!endpoint) return "Endpoint unavailable";
  const [ip, port] = endpoint;
  return ip.includes(":") ? `[${ip}]:${port}` : `${ip}:${port}`;
}

function featureValue(features: FlowFeatures | undefined, key: string): unknown {
  return features?.[key];
}

function makeOutcomeRows(data: CaptureExports) {
  let eventIndex = 0;
  return data.outcomes.map((outcome) => {
    let event: IntelligenceEvent | undefined;
    if (outcome.outcome === "predicted") {
      const candidate = data.intelligence[eventIndex];
      eventIndex += 1;
      if (candidate?.flow_id === outcome.flow_id) event = candidate;
    }
    return { outcome, event };
  });
}

function WindowPanel({
  title,
  eyebrow,
  className = "",
  children,
}: {
  title: string;
  eyebrow?: string;
  className?: string;
  children: ReactNode;
}) {
  return (
    <section className={`window-panel ${className}`}>
      <div className="panel-titlebar">
        <div className="panel-controls" aria-hidden="true">
          <span />
          <span />
          <span />
        </div>
        <span className="panel-window-name">{title}</span>
        <span className="panel-window-mark" aria-hidden="true">✦</span>
      </div>
      <div className="panel-body">
        {eyebrow && <div className="section-eyebrow">{eyebrow}</div>}
        {children}
      </div>
    </section>
  );
}

function ConfidenceBadge({
  category,
  insufficient,
}: {
  category?: string;
  insufficient?: boolean;
}) {
  const value = insufficient ? "Insufficient" : category ?? "Unrated";
  const kind = insufficient ? "insufficient" : value.toLowerCase();
  return <span className={`confidence-badge ${kind}`}>{value}</span>;
}

function StatTile({
  label,
  value,
  note,
  icon,
  accent = "pink",
}: {
  label: string;
  value: string;
  note: string;
  icon: string;
  accent?: string;
}) {
  return (
    <div className={`stat-tile accent-${accent}`}>
      <div className="stat-topline">
        <span className="stat-label">{label}</span>
        <span className="stat-icon" aria-hidden="true">{icon}</span>
      </div>
      <strong className="stat-value">{value}</strong>
      <span className="stat-note">{note}</span>
    </div>
  );
}

function SnapshotTag({ label = "EXPORT SNAPSHOT" }: { label?: string }) {
  return (
    <span className="snapshot-tag">
      <span className="snapshot-dot" />
      {label}
    </span>
  );
}

function PacketPulse({ data }: { data: CaptureExports }) {
  const bins = Array.from({ length: 32 }, () => 0);
  const total = data.outcomes.length;
  data.outcomes.forEach((_, index) => {
    const slot = Math.min(31, Math.floor((index / Math.max(total, 1)) * 32));
    bins[slot] += 1;
  });
  const maximum = Math.max(...bins, 1);
  const points = bins
    .map((count, index) => {
      const x = 20 + (index / (bins.length - 1)) * 600;
      const y = 98 - (count / maximum) * 70;
      return `${x},${y}`;
    })
    .join(" ");

  return (
    <div className="chart-wrap">
      <svg
        className="pulse-chart"
        viewBox="0 0 640 130"
        role="img"
        aria-label={`Packet outcome volume across ${formatNumber(total)} captured packets`}
      >
        <defs>
          <linearGradient id="pulse-fill" x1="0" x2="0" y1="0" y2="1">
            <stop offset="0%" stopColor="#ff8ed2" stopOpacity=".36" />
            <stop offset="100%" stopColor="#84f4ee" stopOpacity="0" />
          </linearGradient>
          <filter id="pulse-glow" x="-30%" y="-30%" width="160%" height="160%">
            <feGaussianBlur stdDeviation="3" result="blur" />
            <feMerge>
              <feMergeNode in="blur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
        </defs>
        {[30, 60, 90].map((y) => (
          <line key={y} x1="20" y1={y} x2="620" y2={y} className="chart-gridline" />
        ))}
        <polygon points={`20,112 ${points} 620,112`} fill="url(#pulse-fill)" />
        <polyline
          points={points}
          fill="none"
          stroke="#ff9bdc"
          strokeWidth="2.5"
          strokeLinejoin="round"
          strokeLinecap="round"
          filter="url(#pulse-glow)"
        />
        {bins.map((count, index) => {
          if (index % 5 !== 0 || count === 0) return null;
          const x = 20 + (index / (bins.length - 1)) * 600;
          const y = 98 - (count / maximum) * 70;
          return <circle key={index} cx={x} cy={y} r="3" className="chart-point" />;
        })}
      </svg>
      <div className="chart-axis">
        <span>Capture packet 1</span>
        <span>Ordered packet outcomes</span>
        <span>Packet {formatNumber(total)}</span>
      </div>
    </div>
  );
}

function ProtocolDonut({ summary }: { summary: CaptureExports["summary"] }) {
  const protocols = Object.entries(summary.protocol_distribution ?? {}).filter(
    ([, count]) => numberValue(count) > 0,
  );
  const total = protocols.reduce((sum, [, count]) => sum + numberValue(count), 0);
  let cursor = 0;
  const stops = protocols.map(([, count], index) => {
    const start = cursor;
    cursor += total ? (numberValue(count) / total) * 100 : 0;
    return `${chartColors[index % chartColors.length]} ${start}% ${cursor}%`;
  });
  const background = stops.length
    ? `conic-gradient(${stops.join(", ")})`
    : "conic-gradient(#4c3a69 0 100%)";

  return (
    <div className="donut-layout">
      <div className="donut-chart" style={{ background }} aria-label="Protocol distribution">
        <div className="donut-hole">
          <strong>{formatNumber(total)}</strong>
          <span>packets</span>
        </div>
      </div>
      <ul className="chart-legend">
        {protocols.map(([protocol, count], index) => (
          <li key={protocol}>
            <span className="legend-swatch" style={{ background: chartColors[index % chartColors.length] }} />
            <span>{protocol}</span>
            <strong>{formatNumber(count)}</strong>
          </li>
        ))}
        {protocols.length === 0 && <li className="muted-copy">No protocol totals in this export.</li>}
      </ul>
    </div>
  );
}

function PacketOutcomeTable({
  rows,
  onSelect,
}: {
  rows: ReturnType<typeof makeOutcomeRows>;
  onSelect: (event: IntelligenceEvent | undefined, outcome: PredictionOutcome) => void;
}) {
  return (
    <div className="table-scroll">
      <table className="data-table">
        <thead>
          <tr>
            <th>Capture #</th>
            <th>Flow</th>
            <th>Observed endpoints</th>
            <th>Outcome / prediction event</th>
            <th>Confidence</th>
            <th>Evidence</th>
          </tr>
        </thead>
        <tbody>
          {rows.map(({ outcome, event }, index) => (
            <tr
              key={`${outcome.capture_packet_index}-${index}`}
              className="clickable-row"
              onClick={() => onSelect(event, outcome)}
              onKeyDown={(keyboardEvent) => {
                if (keyboardEvent.key === "Enter" || keyboardEvent.key === " ") {
                  keyboardEvent.preventDefault();
                  onSelect(event, outcome);
                }
              }}
              tabIndex={0}
            >
              <td className="mono-cell">#{formatNumber(outcome.capture_packet_index)}</td>
              <td>{outcome.flow_id == null ? "—" : `F-${outcome.flow_id}`}</td>
              <td className="endpoint-cell">
                {event ? (
                  <>
                    <span>{endpointText(event.source)}</span>
                    <small>to {endpointText(event.destination)}</small>
                  </>
                ) : (
                  <span className="muted-copy">No tracked flow</span>
                )}
              </td>
              <td>
                {event ? (
                  <div className="event-label">
                    <strong>{event.predicted_communication_type ?? "Unlabelled"}</strong>
                    <span>{outcome.outcome}</span>
                  </div>
                ) : (
                  <div className="event-label">
                    <strong>{outcome.outcome}</strong>
                    <span>{outcome.reason ?? outcome.stage ?? "No prediction event"}</span>
                  </div>
                )}
              </td>
              <td>
                {event ? (
                  <ConfidenceBadge
                    category={event.confidence_category}
                    insufficient={event.insufficient_evidence}
                  />
                ) : (
                  <span className="muted-copy">—</span>
                )}
              </td>
              <td>{event?.traffic_direction ?? outcome.reason ?? "Select for packet layers"}</td>
            </tr>
          ))}
          {rows.length === 0 && (
            <tr><td colSpan={6} className="empty-table">No matching packet outcomes.</td></tr>
          )}
        </tbody>
      </table>
    </div>
  );
}

function OverviewPage({
  data,
  navigate,
  capture,
}: {
  data: CaptureExports;
  navigate: (page: PageId) => void;
  capture: CaptureSession;
}) {
  const captureIsActive = ["STARTING", "RUNNING", "STOPPING", "PROCESSING"].includes(
    capture.status?.state ?? "",
  );
  const captureIsProcessing = capture.status?.state === "PROCESSING";
  const summary = captureIsActive
    ? capture.live.summary ?? data.summary
    : data.summary;
  const flowPredictions = data.finalPredictions;
  const livePredictions = capture.live.predictionEvents;
  const predictions = captureIsActive ? livePredictions : flowPredictions;
  const alertRows = captureIsActive && capture.live.alerts.length > 0
    ? capture.live.alerts.map((alert) => ({
        type: String(alert.type ?? "Behavioural observation"),
        severity: String(alert.severity ?? "INFO"),
        description: String(alert.description ?? ""),
        timestamp: String(alert.timestamp ?? ""),
      }))
    : data.alerts;
  return (
    <>
      <section className="dream-hero">
        <div className="hero-copy">
          <div className="hero-kicker"><span>✦</span> NETWORK INTELLIGENCE / DREAM MODE</div>
          <h1>
            <span className="brand-name-line">Network-Intelligence-</span>
            <br />
            <span className="brand-name-line">and-eXploration-System</span>
          </h1>
          <p>
            A softer window into network behaviour. NYX follows the shape of
            encrypted traffic through observable flow metadata—never payload decryption.
          </p>
          <div className="hero-actions">
            <button className="button button-primary" onClick={() => navigate("monitor")}>
              <span aria-hidden="true">◉</span> Open monitor
            </button>
            <button className="button button-quiet" onClick={() => navigate("flows")}>
              Explore flows <span aria-hidden="true">↗</span>
            </button>
          </div>
          <div className="hero-capture-note">
            <span className="tiny-orbit" /> Snapshot ended {formatTimestamp(summary.capture_end)}
          </div>
        </div>
        <div className="hero-cosmos" aria-hidden="true">
          <div className="hero-planet planet-large" />
          <div className="hero-planet planet-small" />
          <span className="hero-star star-a">✦</span>
          <span className="hero-star star-b">✧</span>
        </div>
        <span className="hero-side-label" aria-hidden="true">OBSERVE / INFER / WONDER</span>
      </section>
      <div className="status-banner overview-status">
        <span className="status-glyph">{captureIsActive ? "◉" : "◌"}</span>
        <div>
          <strong>
            {captureIsProcessing
              ? "Capture stopped · analyzing buffered packets"
              : captureIsActive
              ? `Capture ${capture.status?.state?.toLowerCase()} · live network evidence`
              : "Latest completed capture · evidence snapshot"}
          </strong>
          <p>
            {captureIsProcessing
              ? "No new packets are being collected. NYX is finishing analysis of packets captured before Stop."
              : captureIsActive
              ? `${formatNumber(summary.active_flows)} active flows · ${formatNumber(summary.completed_flows)} completed · metadata only`
              : `Capture ended ${formatTimestamp(summary.capture_end)} · ${formatNumber(summary.completed_flows)} completed flows in this snapshot`}
          </p>
        </div>
        <SnapshotTag
          label={captureIsProcessing ? "FINALIZING" : captureIsActive ? "LIVE" : "SNAPSHOT"}
        />
      </div>
      <CaptureArchiveActions data={data} capture={capture} active={captureIsActive} />
      {data.sourceType === "offline" && (
        <p className="source-type-banner">Imported offline investigation · packets were not transmitted</p>
      )}

      <div className="stats-grid">
        <StatTile
          label={captureIsProcessing ? "Packets analyzed" : "Packets observed"}
          value={formatNumber(
            captureIsProcessing ? capture.status?.packet_count : summary.total_packets,
          )}
          note={captureIsActive
            ? captureIsProcessing
              ? "Buffered packets only · capture stopped"
              : `${formatNumber(livePredictions.length)} recent prediction events`
            : `${formatNumber(summary.packet_accounting?.successful_predictions)} prediction events`}
          icon="✧"
          accent="pink"
        />
        <StatTile
          label="Completed flows"
          value={formatNumber(summary.completed_flows)}
          note={`${formatNumber(summary.active_flows)} active at export`}
          icon="⌁"
          accent="cyan"
        />
        <StatTile
          label="Captured volume"
          value={formatBytes(summary.total_bytes)}
          note="Packet bytes in this snapshot"
          icon="◌"
          accent="violet"
        />
        <StatTile
          label="Wall-clock window"
          value={formatDuration(summary.capture_wall_clock_duration_seconds)}
          note={`Active observation ${formatDuration(summary.capture_active_packet_observation_duration_seconds)}`}
          icon="◷"
          accent="peach"
        />
      </div>

      <div className="content-grid content-grid-two">
        <WindowPanel title="capture pulse.exe" eyebrow="PACKET OUTCOMES / ORDERED CAPTURE">
          <div className="panel-heading-row">
            <h2>Traffic, in little waves</h2>
            <span className="tiny-label">N = {formatNumber(data.outcomes.length)}</span>
          </div>
          <PacketPulse data={data} />
        </WindowPanel>
        <WindowPanel title="protocol garden" eyebrow="OBSERVED TRANSPORTS">
          <div className="panel-heading-row">
            <h2>Protocol mix</h2>
            <span className="tiny-label">No port-only app claims</span>
          </div>
          <ProtocolDonut summary={summary} />
        </WindowPanel>
      </div>

      <WindowPanel title="flow constellations" eyebrow="FINAL COMPLETED-FLOW PREDICTIONS">
        <div className="panel-heading-row">
          <h2>{captureIsActive ? "Current flow evidence" : "Signals with their confidence intact"}</h2>
          <button className="text-button" onClick={() => navigate("intelligence")}>
            All intelligence <span aria-hidden="true">↗</span>
          </button>
        </div>
        <div className="prediction-strip">
          {predictions.slice(0, 4).map((prediction) => (
            <PredictionMiniCard key={prediction.flow_id} prediction={prediction} />
          ))}
          {predictions.length === 0 && (
            <EmptyNote>
              {captureIsActive
                ? "No flow has enough observed traffic to report a prediction yet."
                : "No completed-flow predictions in this export."}
            </EmptyNote>
          )}
        </div>
      </WindowPanel>
      <WindowPanel title="investigation-queue" eyebrow="BEHAVIOURAL CHANGES / NEXT SIGNALS">
        <div className="panel-heading-row">
          <div>
            <h2>What may need a closer look</h2>
            <p className="panel-subtitle">Alerts are observations, not threat verdicts; low-severity unfamiliar-port notes are informational.</p>
          </div>
          <button className="text-button" onClick={() => navigate("alerts")}>All observations ↗</button>
        </div>
        {alertRows.length > 0 ? (
          <div className="overview-alert-list">
            {alertRows.slice(0, 3).map((alert, index) => (
              <article className="overview-alert" key={`${alert.type}-${alert.timestamp}-${index}`}>
                <span className={`severity-chip ${alert.severity.toLowerCase()}`}>{alert.severity}</span>
                <div>
                  <strong>{alert.type.replaceAll("_", " ")}</strong>
                  <p>{alert.description}</p>
                </div>
              </article>
            ))}
          </div>
        ) : (
          <EmptyNote>No behavioural changes have crossed the current alert rules.</EmptyNote>
        )}
      </WindowPanel>
    </>
  );
}

function PredictionMiniCard({ prediction }: { prediction: IntelligenceEvent }) {
  return (
    <article className="prediction-mini">
      <div className="mini-flow-id">FLOW / {prediction.flow_id}</div>
      <strong>{prediction.predicted_communication_type ?? "Prediction unavailable"}</strong>
      <div className="mini-prediction-meta">
        <ConfidenceBadge
          category={prediction.confidence_category}
          insufficient={prediction.insufficient_evidence}
        />
        <span>
          {typeof prediction.confidence === "number"
            ? `${Math.round(numberValue(prediction.confidence) * 100)}% model score`
            : "No score available"}
        </span>
      </div>
      <div className="mini-flow-endpoint">
        {endpointText(prediction.source)} <span>→</span> {endpointText(prediction.destination)}
      </div>
    </article>
  );
}

function CaptureControls({
  capture,
  selectedInterfaceId,
  onSelectedInterfaceChange,
  interfaceSelectionNotice,
}: {
  capture: CaptureSession;
  selectedInterfaceId: string;
  onSelectedInterfaceChange: (interfaceId: string) => void;
  interfaceSelectionNotice: string | null;
}) {
  const [duration, setDuration] = useState("0");
  const currentState = capture.status?.state ?? "IDLE";
  const isActive = ["STARTING", "RUNNING", "STOPPING", "PROCESSING"].includes(currentState);
  const parsedDuration = Number(duration);
  const durationIsValid = Number.isInteger(parsedDuration)
    && parsedDuration >= 0
    && parsedDuration <= 86400;

  return (
    <WindowPanel title="capture.control.exe" eyebrow="LOCAL NYX CAPTURE SERVICE">
      <div className="capture-controls-grid">
        <label className="capture-field">
          <span>Network interface</span>
          <select
            id="capture-interface"
            aria-label="Network interface"
            value={selectedInterfaceId}
            onChange={(event) => onSelectedInterfaceChange(event.target.value)}
          >
            <option value="">Select an interface</option>
            {capture.interfaces.map((networkInterface) => (
              <option
                key={networkInterface.id}
                value={networkInterface.id}
                disabled={!networkInterface.available}
              >
                {networkInterface.name} · {networkInterface.status}
              </option>
            ))}
          </select>
        </label>
        <label className="capture-field">
          <span>Auto-stop duration (seconds, 0 = manual stop)</span>
          <input
            aria-label="Capture duration in seconds"
            type="number"
            min="0"
            max="86400"
            value={duration}
            onChange={(event) => setDuration(event.target.value)}
          />
        </label>
        <div className="capture-actions">
          <button
            className="button button-primary"
            disabled={
              capture.connectionState !== "connected"
              || !selectedInterfaceId
              || !durationIsValid
              || isActive
            }
            onClick={() => void capture.start(selectedInterfaceId, parsedDuration)}
          >
            <span aria-hidden="true">◉</span> Start capture
          </button>
          <button
            className="button button-quiet"
            disabled={!["STARTING", "RUNNING"].includes(currentState)}
            onClick={() => void capture.stop()}
          >
            Stop capture
          </button>
        </div>
      </div>
      <div className="capture-service-status" aria-live="polite">
        <span className={`capture-state-indicator state-${currentState.toLowerCase()}`} />
        <strong>{currentState}</strong>
        <span>Service {capture.connectionState}</span>
        {isActive && (
          <span>Elapsed {formatDuration(capture.status?.elapsed_seconds)}</span>
        )}
      </div>
      {interfaceSelectionNotice && (
        <p className="capture-message" role="status">{interfaceSelectionNotice}</p>
      )}
      {capture.interfaces.length === 0 && (
        <p className="capture-message">No capture interfaces were returned by the backend.</p>
      )}
      {capture.error && (
        <p className="capture-message capture-error" role="alert">{capture.error}</p>
      )}
      {currentState === "STOPPING" && (
        <p className="capture-message" role="status">
          Stop requested. Waiting for the packet source to stop.
        </p>
      )}
      {currentState === "PROCESSING" && (
        <p className="capture-message" role="status">
          Capture source stopped. NYX is analyzing packets captured before Stop; no new packets are being collected.
        </p>
      )}
    </WindowPanel>
  );
}

function PcapImportControl({
  onImported,
}: {
  onImported: (results: CaptureExports) => void;
}) {
  const [file, setFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const importFile = async () => {
    if (!file) return;
    setBusy(true);
    setError(null);
    try {
      onImported(await uploadPcap(file));
      setFile(null);
    } catch (requestError: unknown) {
      setError(requestError instanceof Error ? requestError.message : "PCAP import failed.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <WindowPanel title="offline.investigation" eyebrow="IMPORT / ANALYZE PCAP">
      <div className="pcap-import-controls">
        <label className="capture-field">
          <span>Classic PCAP file · up to 50 MiB / 100,000 packets</span>
          <input
            aria-label="PCAP file to import"
            type="file"
            accept=".pcap,application/vnd.tcpdump.pcap"
            onChange={(event) => {
              setFile(event.target.files?.[0] ?? null);
              setError(null);
            }}
          />
        </label>
        <button
          className="button button-primary"
          disabled={!file || busy}
          onClick={() => void importFile()}
        >
          {busy ? "Analyzing offline capture…" : "Import and analyze"}
        </button>
      </div>
      <p className="panel-subtitle">Offline analysis uses a separate flow tracker and session. Packets are never transmitted. PCAPNG and malformed captures are rejected.</p>
      {error && <p className="capture-message capture-error" role="alert">{error}</p>}
    </WindowPanel>
  );
}

function CaptureArchiveActions({
  data,
  capture,
  active,
}: {
  data: CaptureExports;
  capture: CaptureSession;
  active: boolean;
}) {
  const [error, setError] = useState<string | null>(null);
  const available = active
    ? capture.status?.pcap_export?.available
    : data.pcapExport?.available;
  if (!available) return null;

  const download = async () => {
    setError(null);
    try {
      await downloadCapturePcap(active ? undefined : data.captureId);
    } catch (requestError: unknown) {
      setError(requestError instanceof Error ? requestError.message : "PCAP download failed.");
    }
  };

  return (
    <div className="pcap-download-row">
      <span className="panel-subtitle">
        Original packet bytes · {formatBytes(active
          ? capture.status?.pcap_export?.file_size_bytes
          : data.pcapExport?.file_size_bytes)}
      </span>
      <button className="button button-quiet" onClick={() => void download()}>
        Download original PCAP
      </button>
      {error && <span className="capture-message capture-error" role="alert">{error}</span>}
    </div>
  );
}

function LiveCapturePanel({
  capture,
  onSelectPacket,
}: {
  capture: CaptureSession;
  onSelectPacket: (packetIndex: number) => void;
}) {
  const latestPrediction = capture.live.predictionEvents[0];
  const latestFlow = capture.live.flows[0];
  const latestAlert = capture.live.alerts[0];
  const summary = capture.live.summary;
  const packet = capture.live.latestPacket;
  const endpointTextForFlow = (endpoint: [string, number]) =>
    endpoint[0].includes(":") ? `[${endpoint[0]}]:${endpoint[1]}` : `${endpoint[0]}:${endpoint[1]}`;
  const endpointTextForPacket = (address?: string, port?: number, mac?: string) => {
    if (!address) return mac ?? "—";
    if (port === undefined) return address;
    return address.includes(":") ? `[${address}]:${port}` : `${address}:${port}`;
  };

  return (
    <WindowPanel title="live.signal" eyebrow="REAL CAPTURE UPDATES · THROTTLED STREAM">
      <div className="live-summary-grid">
        <MiniMetric
          label={capture.status?.state === "PROCESSING" ? "Packets analyzed" : "Packets"}
          value={formatNumber(capture.status?.packet_count ?? summary?.total_packets)}
        />
        <MiniMetric label="Bytes" value={formatBytes(summary?.total_bytes)} />
        <MiniMetric label="Active flows" value={formatNumber(summary?.active_flows)} />
        <MiniMetric label="Completed flows" value={formatNumber(summary?.completed_flows)} />
      </div>
      <div className="live-rate-grid">
        <MiniMetric
          label="Packet rate · rolling 5s"
          value={`${numberValue(capture.trafficRate?.packetsPerSecond).toFixed(1)} packets/s`}
        />
        <MiniMetric
          label="Byte rate · rolling 5s"
          value={`${formatBytes(capture.trafficRate?.bytesPerSecond)}/s`}
        />
        <div className="traffic-phase">
          <span className={`traffic-phase-dot ${capture.trafficRate?.phase?.toLowerCase() ?? "waiting"}`} />
          <strong>
            {capture.trafficRate?.phase === "BURST"
              ? "Packet burst observed in latest batch"
              : capture.trafficRate?.phase === "PAUSE"
                ? `No packets for ${capture.trafficRate.secondsSinceLastPacket ?? 0}s`
                : capture.trafficRate?.phase === "WAITING"
                  ? "Waiting for packet activity"
                  : "Traffic observed"}
          </strong>
        </div>
      </div>
      <div className="live-detail-grid">
        <div className="live-detail">
          <span className="capture-detail-label">Latest packet observation</span>
          {packet ? (
            <strong>
              {String(packet.protocol ?? "Unknown")} · {String(packet.src_ip ?? "—")} → {String(packet.dst_ip ?? "—")}
              {" · "}{formatBytes(packet.size)}
            </strong>
          ) : <strong>No packet update received yet.</strong>}
        </div>
        <div className="live-detail">
          <span className="capture-detail-label">Latest prediction event</span>
          {latestPrediction ? (
            <div className="live-prediction">
              <strong>{latestPrediction.predicted_communication_type ?? "Unavailable"}</strong>
              <ConfidenceBadge
                category={latestPrediction.confidence_category}
                insufficient={latestPrediction.insufficient_evidence}
              />
            </div>
          ) : <strong>No live prediction event received yet.</strong>}
        </div>
        <div className="live-detail">
          <span className="capture-detail-label">Latest flow update</span>
          {latestFlow ? (
            <strong>
              Flow {latestFlow.flow_id} · {latestFlow.protocol} · {formatNumber(latestFlow.packet_count)} packets
              <small>{endpointTextForFlow(latestFlow.source)} → {endpointTextForFlow(latestFlow.destination)}</small>
            </strong>
          ) : <strong>No live flow update received yet.</strong>}
        </div>
        <div className="live-detail">
          <span className="capture-detail-label">Latest behavioural alert</span>
          {latestAlert ? (
            <strong>
              {String(latestAlert.type ?? "Observation")} · {String(latestAlert.severity ?? "INFO")}
              <small>{String(latestAlert.description ?? "")}</small>
            </strong>
          ) : <strong>No live alerts received yet.</strong>}
        </div>
      </div>
      <div className="live-packet-stream">
        <div className="panel-heading-row">
          <div>
            <h2>Live packets</h2>
            <p className="panel-subtitle">Newest packets from this capture · latest 100 shown</p>
          </div>
          <span className="tiny-label">{formatNumber(capture.live.packets.length)} visible</span>
        </div>
        <div className="table-scroll live-packet-scroll">
          <table className="data-table live-packet-table" aria-label="Live captured packets">
            <thead>
              <tr>
                <th>No.</th>
                <th>Time</th>
                <th>Protocol</th>
                <th>Source</th>
                <th>Destination</th>
                <th>Length</th>
              </tr>
            </thead>
            <tbody>
              {capture.live.packets.map((livePacket, index) => (
                <LivePacketRow
                  key={livePacket.packet_number ?? `${livePacket.timestamp ?? "packet"}-${index}`}
                  packet={livePacket}
                  endpointText={endpointTextForPacket}
                  onSelect={() => {
                    if (livePacket.packet_number !== undefined) {
                      onSelectPacket(livePacket.packet_number);
                    }
                  }}
                />
              ))}
              {capture.live.packets.length === 0 && (
                <tr>
                  <td className="empty-table" colSpan={6}>
                    Waiting for packets from the selected interface…
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </WindowPanel>
  );
}

function LivePacketRow({
  packet,
  endpointText,
  onSelect,
}: {
  packet: CaptureLivePacket;
  endpointText: (address?: string, port?: number, mac?: string) => string;
  onSelect: () => void;
}) {
  return (
    <tr className="clickable-row" onClick={onSelect} tabIndex={0} onKeyDown={(event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        onSelect();
      }
    }}>
      <td className="mono-cell">{packet.packet_number === undefined ? "—" : `#${packet.packet_number}`}</td>
      <td>{formatTimestamp(packet.timestamp)}</td>
      <td><span className="protocol-chip">{packet.protocol ?? "Unknown"}</span></td>
      <td className="mono-cell">{endpointText(packet.src_ip, packet.src_port, packet.src_mac)}</td>
      <td className="mono-cell">{endpointText(packet.dst_ip, packet.dst_port, packet.dst_mac)}</td>
      <td className="mono-cell">{formatBytes(packet.size)}</td>
    </tr>
  );
}

function MonitorPage({
  data,
  capture,
  selectedInterfaceId,
  onSelectedInterfaceChange,
  interfaceSelectionNotice,
  onImported,
  onSelectPacket,
}: {
  data: CaptureExports;
  capture: CaptureSession;
  selectedInterfaceId: string;
  onSelectedInterfaceChange: (interfaceId: string) => void;
  interfaceSelectionNotice: string | null;
  onImported: (results: CaptureExports) => void;
  onSelectPacket: (packetIndex: number) => void;
}) {
  const isActive = ["STARTING", "RUNNING", "STOPPING", "PROCESSING"].includes(capture.status?.state ?? "");
  const isProcessing = capture.status?.state === "PROCESSING";
  const summary = isActive ? capture.live.summary : data.summary;
  const packetCount = isActive
    ? capture.status?.packet_count ?? summary?.total_packets
    : data.summary.total_packets;
  const wholePacketRate = summary?.whole_capture_packet_rate_per_second
    ?? data.summary.whole_capture_packet_rate_per_second;
  const activePacketRate = summary?.capture_active_observation_packet_rate_per_second
    ?? data.summary.capture_active_observation_packet_rate_per_second;

  return (
    <>
      <div className="status-banner">
        <span className="status-glyph">◌</span>
        <div>
          <strong>
            {isProcessing
              ? "Capture stopped · analyzing buffered packets"
              : isActive
                ? "Live capture · real packet observations"
                : "Capture monitor · live service available"}
          </strong>
          <p>
            {isProcessing
              ? "No new packets are being collected. NYX is finishing analysis of packets captured before Stop."
              : isActive
              ? "Live counters and analysis updates come from the active Scapy capture. The stream is throttled; completed exports retain the full recorded history."
              : "Start a capture using an available backend interface, or inspect the latest completed export snapshot below."}
          </p>
        </div>
        <SnapshotTag
          label={isProcessing
            ? "FINALIZING"
            : isActive ? "LIVE CAPTURE" : "EXPORT SNAPSHOT"}
        />
      </div>
      <CaptureControls
        capture={capture}
        selectedInterfaceId={selectedInterfaceId}
        onSelectedInterfaceChange={onSelectedInterfaceChange}
        interfaceSelectionNotice={interfaceSelectionNotice}
      />
      <PcapImportControl onImported={onImported} />
      <CaptureArchiveActions data={data} capture={capture} active={isActive} />
      {data.sourceType === "offline" && (
        <p className="source-type-banner">
          Imported offline investigation · {formatNumber(data.summary.total_packets)} packets · no live interface used
        </p>
      )}
      {(isActive || capture.live.packets.length > 0) && (
        <LiveCapturePanel capture={capture} onSelectPacket={onSelectPacket} />
      )}
      <div className="stats-grid">
        <StatTile
          label={isProcessing ? "Packets analyzed" : "Packets observed"}
          value={formatNumber(packetCount)}
          note={isProcessing
            ? "Buffered packets only · capture stopped"
            : isActive ? "Current capture" : "Latest completed capture"}
          icon="◉"
          accent="pink"
        />
        <StatTile label="Capture duration" value={isActive ? formatDuration(capture.status?.elapsed_seconds) : formatDuration(data.summary.capture_wall_clock_duration_seconds)} note="Wall-clock duration" icon="◷" accent="cyan" />
        <StatTile label="Whole / active packet rates" value={`${numberValue(wholePacketRate).toFixed(2)} / ${numberValue(activePacketRate).toFixed(2)}`} note="Packets/s · capture / observed bursts" icon="⌁" accent="violet" />
        <StatTile label="Bytes observed" value={formatBytes(summary?.total_bytes ?? data.summary.total_bytes)} note="Packet bytes, not payload content" icon="◇" accent="peach" />
      </div>
      <WindowPanel title="monitor.wave" eyebrow="CAPTURE ORDER / NOT WALL-CLOCK SCALE">
        <div className="panel-heading-row">
          <h2>Packet outcome cadence</h2>
          <span className="status-inline"><i /> Exported observations</span>
        </div>
        <PacketPulse data={data} />
      </WindowPanel>
      <WindowPanel title="flow signals" eyebrow="LATEST COMPLETED FLOWS">
        <div className="flow-signal-list">
          {data.finalPredictions.map((flow) => (
            <div className="flow-signal" key={flow.flow_id}>
              <span className="signal-orbit">✦</span>
              <div className="signal-main">
                <strong>Flow {flow.flow_id} <span>· {flow.protocol}</span></strong>
                <small>{endpointText(flow.source)} → {endpointText(flow.destination)}</small>
              </div>
              <div className="signal-result">
                <strong>{flow.predicted_communication_type ?? "Unavailable"}</strong>
                <ConfidenceBadge category={flow.confidence_category} insufficient={flow.insufficient_evidence} />
              </div>
            </div>
          ))}
          {data.finalPredictions.length === 0 && <EmptyNote>No completed flows were exported.</EmptyNote>}
        </div>
      </WindowPanel>
    </>
  );
}

function PacketExplorer({
  data,
  rows,
  query,
  setQuery,
  onSelect,
}: {
  data: CaptureExports;
  rows: ReturnType<typeof makeOutcomeRows>;
  query: string;
  setQuery: (value: string) => void;
  onSelect: (event: IntelligenceEvent | undefined, outcome: PredictionOutcome) => void;
}) {
  const filtered = rows.filter(({ outcome, event }) => {
    const searchText = [
      outcome.capture_packet_index,
      outcome.flow_id,
      outcome.outcome,
      outcome.predicted_communication_type,
      outcome.reason,
      event?.predicted_communication_type,
      endpointText(event?.source),
      endpointText(event?.destination),
    ].join(" ").toLowerCase();
    return searchText.includes(query.toLowerCase());
  });
  return (
    <WindowPanel title="packet observatory" eyebrow="CAPTURED PACKET OUTCOMES">
      <div className="panel-heading-row">
        <div>
          <h2>Packet explorer</h2>
          <p className="panel-subtitle">Prediction and processing records only; raw payload bytes are not exported.</p>
        </div>
        <span className="tiny-label">{formatNumber(filtered.length)} / {formatNumber(rows.length)} outcomes</span>
      </div>
      <label className="search-field">
        <span aria-hidden="true">⌕</span>
        <input
          aria-label="Search packet outcomes"
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          placeholder="Search flow, endpoint, label…"
        />
        <kbd>FILTER</kbd>
      </label>
      <PacketOutcomeTable
        rows={filtered}
        onSelect={(event, outcome) => onSelect(event, outcome)}
      />
      <div className="table-footnote">
        <span>EVENT HISTORY PRESERVED</span>
        <span>{formatNumber(data.intelligence.length)} packet-level prediction records</span>
      </div>
    </WindowPanel>
  );
}

function FlowExplorer({
  data,
  query,
  setQuery,
  onSelect,
}: {
  data: CaptureExports;
  query: string;
  setQuery: (value: string) => void;
  onSelect: (flow: FlowCsvRow, prediction?: FinalFlowPrediction) => void;
}) {
  const predictionByFlow = new Map(data.finalPredictions.map((prediction) => [prediction.flow_id, prediction]));
  const filtered = data.flows.filter((flow) =>
    [
      flow.flow_id,
      flow.protocol,
      flow.source_ip,
      flow.source_port,
      flow.destination_ip,
      flow.destination_port,
      predictionByFlow.get(Number(flow.flow_id))?.predicted_communication_type,
    ].join(" ").toLowerCase().includes(query.toLowerCase()),
  );
  return (
    <WindowPanel title="flow atlas" eyebrow="BIDIRECTIONAL TCP / UDP FLOWS">
      <div className="panel-heading-row">
        <div>
          <h2>Flow explorer</h2>
          <p className="panel-subtitle">Endpoint order follows the first-observed packet; select a row for its evidence.</p>
        </div>
        <span className="tiny-label">{formatNumber(filtered.length)} flows</span>
      </div>
      <label className="search-field">
        <span aria-hidden="true">⌕</span>
        <input
          aria-label="Search flows"
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          placeholder="Search flow ID, protocol, endpoint…"
        />
        <kbd>FILTER</kbd>
      </label>
      <div className="table-scroll">
        <table className="data-table">
          <thead>
            <tr>
              <th>Flow</th>
              <th>Protocol</th>
              <th>First-observed source → destination</th>
              <th>Packets</th>
              <th>Bytes</th>
              <th>Active duration</th>
              <th>Final inference</th>
            </tr>
          </thead>
          <tbody>
            {filtered.map((flow) => {
              const prediction = predictionByFlow.get(Number(flow.flow_id));
              return (
                <tr
                  key={flow.flow_id}
                  className="clickable-row"
                  tabIndex={0}
                  onClick={() => onSelect(flow, prediction)}
                  onKeyDown={(event) => {
                    if (event.key === "Enter" || event.key === " ") {
                      event.preventDefault();
                      onSelect(flow, prediction);
                    }
                  }}
                >
                  <td className="mono-cell">F-{flow.flow_id}</td>
                  <td><span className="protocol-chip">{flow.protocol}</span></td>
                  <td className="endpoint-cell">
                    <span>{endpointText([flow.source_ip, numberValue(flow.source_port)])}</span>
                    <small>to {endpointText([flow.destination_ip, numberValue(flow.destination_port)])}</small>
                  </td>
                  <td>{formatNumber(flow.packet_count)}</td>
                  <td>{formatBytes(flow.total_bytes)}</td>
                  <td>{formatDuration(flow.active_packet_observation_duration_seconds)}</td>
                  <td>
                    {prediction ? (
                      <div className="event-label">
                        <strong>{prediction.predicted_communication_type ?? "Unavailable"}</strong>
                        <ConfidenceBadge category={prediction.confidence_category} insufficient={prediction.insufficient_evidence} />
                      </div>
                    ) : <span className="muted-copy">No final result</span>}
                  </td>
                </tr>
              );
            })}
            {filtered.length === 0 && <tr><td colSpan={7} className="empty-table">No matching flows.</td></tr>}
          </tbody>
        </table>
      </div>
      <div className="table-footnote">
        <span>CANONICAL IDENTITY REMAINS BIDIRECTIONAL</span>
        <span>Flow rows preserve the observed source/destination order.</span>
      </div>
    </WindowPanel>
  );
}

function IntelligencePage({ data }: { data: CaptureExports }) {
  return (
    <div className="intelligence-list">
      {data.finalPredictions.map((prediction) => (
        <WindowPanel
          key={prediction.flow_id}
          title={`flow-${String(prediction.flow_id).padStart(2, "0")}.intel`}
          eyebrow={`FINAL FLOW RESULT / ${prediction.protocol}`}
          className="intel-window"
        >
          <div className="intel-topline">
            <div>
              <h2>{prediction.predicted_communication_type ?? "Prediction unavailable"}</h2>
              <div className="intel-endpoints">
                {endpointText(prediction.source)} <span>→</span> {endpointText(prediction.destination)}
              </div>
            </div>
            <ConfidenceBadge category={prediction.confidence_category} insufficient={prediction.insufficient_evidence} />
          </div>
          <div className="confidence-meter">
            <div className="meter-label"><span>Model score</span><strong>{(numberValue(prediction.confidence) * 100).toFixed(1)}%</strong></div>
            <div className="meter-track"><span style={{ width: `${Math.min(100, Math.max(0, numberValue(prediction.confidence) * 100))}%` }} /></div>
          </div>
          <div className="intel-foot">
            <span>{formatNumber(prediction.supporting_features?.packet_count)} packets</span>
            <span>{formatBytes(prediction.supporting_features?.total_bytes)}</span>
            <span>{formatDuration(prediction.supporting_features?.duration_seconds)} observed</span>
            <span className="status-word">{prediction.insufficient_evidence ? "Evidence insufficient" : "Evidence available"}</span>
          </div>
          {prediction.supporting_evidence && prediction.supporting_evidence.length > 0 && (
            <ul className="evidence-list">
              {prediction.supporting_evidence.map((evidence) => <li key={evidence}>{evidence}</li>)}
            </ul>
          )}
          {prediction.conflicting_evidence && prediction.conflicting_evidence.length > 0 && (
            <p className="uncertainty-note">◇ {prediction.conflicting_evidence.join(" ")}</p>
          )}
          <p className="caveat-copy">Observable metadata only. Payload decryption is not performed; model scores are not calibrated.</p>
        </WindowPanel>
      ))}
      {data.finalPredictions.length === 0 && <EmptyNote>No final flow predictions were exported.</EmptyNote>}
    </div>
  );
}

function AlertsPage({ data }: { data: CaptureExports }) {
  return (
    <WindowPanel title="soft signal inbox" eyebrow="BEHAVIOURAL OBSERVATIONS">
      <div className="panel-heading-row">
        <div>
          <h2>Alerts, gently surfaced</h2>
          <p className="panel-subtitle">Rule observations from the capture; a port match is not proof of an application.</p>
        </div>
        <span className="tiny-label">{formatNumber(data.alerts.length)} exported alerts</span>
      </div>
      <p className="alert-disclaimer">
        A low-severity uncommon-port observation is informational, not evidence of malicious activity.
        Correlate changes with flow timing, volume, repetition, and other supporting evidence.
      </p>
      {data.alerts.length > 0 ? (
        <div className="alert-list">
          {data.alerts.map((alert, index) => (
            <article className="alert-item" key={`${alert.timestamp}-${index}`}>
              <span className="alert-mark" aria-hidden="true">✧</span>
              <div className="alert-body">
                <div className="alert-meta">
                  <span className="alert-type">{alert.type.replaceAll("_", " ")}</span>
                  <span className={`severity-chip ${alert.severity.toLowerCase()}`}>{alert.severity}</span>
                </div>
                <p>{alert.description}</p>
                <small>{alert.timestamp}</small>
                {alert.evidence && alert.evidence !== "[]" && (
                  <details className="alert-evidence">
                    <summary>Supporting evidence</summary>
                    <pre>{formatAlertEvidence(alert.evidence)}</pre>
                  </details>
                )}
              </div>
              <span className="alert-sparkle" aria-hidden="true">✦</span>
            </article>
          ))}
        </div>
      ) : (
        <EmptyNote>No behavioural alerts were written for this capture.</EmptyNote>
      )}
    </WindowPanel>
  );
}

function formatAlertEvidence(evidence: string): string {
  try {
    return JSON.stringify(JSON.parse(evidence), null, 2);
  } catch {
    return evidence;
  }
}

function AnalyticsPage({ data }: { data: CaptureExports }) {
  const eventTypes = Object.entries(data.summary.prediction_event_distribution ?? {});
  const totalEventTypes = eventTypes.reduce((sum, [, count]) => sum + numberValue(count), 0);
  const maxEvent = Math.max(...eventTypes.map(([, count]) => numberValue(count)), 1);
  const characteristics = data.summary.traffic_characteristics;
  const trafficTotal =
    numberValue(characteristics?.inbound_bytes) +
    numberValue(characteristics?.outbound_bytes) +
    numberValue(characteristics?.host_local_bytes) +
    numberValue(characteristics?.other_bytes);
  const packetSizes = Object.entries(characteristics?.packet_size_distribution ?? {})
    .filter(([, count]) => numberValue(count) > 0);
  const packetGaps = Object.entries(characteristics?.inter_packet_gap_distribution ?? {})
    .filter(([, count]) => numberValue(count) > 0);
  const flowDurations = [
    { label: "< 1 s", count: 0 },
    { label: "1–10 s", count: 0 },
    { label: "10–60 s", count: 0 },
    { label: "> 60 s", count: 0 },
  ];
  data.flows.forEach((flow) => {
    const duration = numberValue(flow.duration_seconds);
    const bucket = duration < 1 ? 0 : duration < 10 ? 1 : duration < 60 ? 2 : 3;
    flowDurations[bucket].count += 1;
  });

  return (
    <>
      <div className="stats-grid stats-grid-three">
        <StatTile label="Prediction events" value={formatNumber(totalEventTypes)} note="Incremental, packet-level history" icon="✧" accent="pink" />
        <StatTile label="Final flow results" value={formatNumber(data.finalPredictions.length)} note="One result per completed flow" icon="⌁" accent="cyan" />
        <StatTile label="Total bytes" value={formatBytes(data.summary.total_bytes)} note="Across the capture" icon="◌" accent="violet" />
      </div>
      <div className="content-grid content-grid-two">
        <WindowPanel title="inference-spectrum" eyebrow="PACKET-LEVEL CLASS LABEL COUNTS">
          <div className="panel-heading-row"><h2>Prediction event distribution</h2></div>
          <div className="horizontal-bars">
            {eventTypes.map(([label, count], index) => (
              <div className="bar-row" key={label}>
                <div className="bar-label"><span>{label}</span><strong>{formatNumber(count)}</strong></div>
                <div className="bar-track"><span style={{ width: `${(numberValue(count) / maxEvent) * 100}%`, background: chartColors[index % chartColors.length] }} /></div>
              </div>
            ))}
            {eventTypes.length === 0 && <EmptyNote>No prediction events were exported.</EmptyNote>}
          </div>
        </WindowPanel>
        <WindowPanel title="directional-glow" eyebrow="BYTE DIRECTION / OBSERVED">
          <div className="panel-heading-row"><h2>Where bytes travelled</h2></div>
          <div className="direction-stats">
            {[
              ["Inbound", characteristics?.inbound_bytes, "cyan"],
              ["Outbound", characteristics?.outbound_bytes, "pink"],
              ["Host-local", characteristics?.host_local_bytes, "violet"],
              ["Other", characteristics?.other_bytes, "peach"],
            ].map(([label, value, accent]) => {
              const bytes = numberValue(value);
              const percent = trafficTotal ? (bytes / trafficTotal) * 100 : 0;
              return (
                <div className="direction-row" key={String(label)}>
                  <div className="direction-label"><span className={`direction-dot ${accent}`} />{label}<strong>{formatBytes(bytes)}</strong></div>
                  <div className="bar-track"><span className={`bar-${accent}`} style={{ width: `${percent}%` }} /></div>
                </div>
              );
            })}
            {trafficTotal === 0 && <EmptyNote>No directional byte totals were exported.</EmptyNote>}
          </div>
        </WindowPanel>
      </div>
      <WindowPanel title="temporal-window" eyebrow="CAPTURE TIMING">
        <div className="timing-grid">
          <TimingValue label="Wall-clock capture" value={formatDuration(data.summary.capture_wall_clock_duration_seconds)} note="Capture start to end" />
          <TimingValue label="Active packet observation" value={formatDuration(data.summary.capture_active_packet_observation_duration_seconds)} note="Packet bursts only" />
          <TimingValue label="Whole-capture rate" value={`${numberValue(data.summary.whole_capture_packet_rate_per_second).toFixed(2)} packets/s`} note="Total packets ÷ wall-clock time" />
          <TimingValue label="Active-observation rate" value={`${numberValue(data.summary.capture_active_observation_packet_rate_per_second).toFixed(2)} packets/s`} note="Total packets ÷ active observation" />
        </div>
      </WindowPanel>
      <div className="content-grid content-grid-two">
        <WindowPanel title="packet-size-spectrum" eyebrow="OBSERVED PACKET LENGTHS">
          <div className="panel-heading-row">
            <div>
              <h2>Packet-size distribution</h2>
              <p className="panel-subtitle">Counts from captured packet metadata; no payload content is used.</p>
            </div>
          </div>
          <CountDistribution entries={packetSizes} empty="No packet-size histogram was exported." />
        </WindowPanel>
        <WindowPanel title="flow-duration-shapes" eyebrow="COMPLETED FLOW TIMING">
          <div className="panel-heading-row">
            <div>
              <h2>Flow duration patterns</h2>
              <p className="panel-subtitle">Elapsed first-to-last packet time per completed flow.</p>
            </div>
          </div>
          <CountDistribution
            entries=            {flowDurations.map(({ label, count }): [string, number] => [label, count])}
            empty="No completed flows were exported."
          />
        </WindowPanel>
        <WindowPanel title="inter-packet-rhythm" eyebrow="PACKET-TO-PACKET TIME GAPS">
          <div className="panel-heading-row">
            <div>
              <h2>Traffic bursts and pauses</h2>
              <p className="panel-subtitle">Observed inter-packet gaps; long gaps are retained as pauses, not discarded.</p>
            </div>
          </div>
          <CountDistribution entries={packetGaps} empty="No inter-packet gap histogram was exported." />
        </WindowPanel>
        <WindowPanel title="rate-over-time" eyebrow="PACKET TIMESTAMPS / CAPTURE">
          <div className="panel-heading-row">
            <div>
              <h2>Traffic-rate trend</h2>
              <p className="panel-subtitle">
                Counts across the first-to-last observed packet span · interval {formatDuration(characteristics?.packet_rate_timeline_interval_seconds)}.
              </p>
            </div>
          </div>
          <TrafficRateTrend
            timeline={characteristics?.packet_rate_timeline ?? []}
            duration={numberValue(characteristics?.packet_rate_timeline_duration_seconds)}
          />
        </WindowPanel>
      </div>
    </>
  );
}

function CountDistribution({
  entries,
  empty,
}: {
  entries: Array<[string, number]>;
  empty: string;
}) {
  const maximum = Math.max(...entries.map(([, count]) => numberValue(count)), 1);
  return entries.length > 0 ? (
    <div className="horizontal-bars">
      {entries.map(([label, count], index) => (
        <div className="bar-row" key={label}>
          <div className="bar-label"><span>{label}</span><strong>{formatNumber(count)}</strong></div>
          <div className="bar-track">
            <span style={{
              width: `${(numberValue(count) / maximum) * 100}%`,
              background: chartColors[index % chartColors.length],
            }} />
          </div>
        </div>
      ))}
    </div>
  ) : <EmptyNote>{empty}</EmptyNote>;
}

function TrafficRateTrend({
  timeline,
  duration,
}: {
  timeline: Array<{ offset_seconds: number; packet_count: number; byte_count: number }>;
  duration: number;
}) {
  if (timeline.length === 0) return <EmptyNote>No packet timeline was exported.</EmptyNote>;
  const maximum = Math.max(...timeline.map((bucket) => bucket.packet_count), 1);
  const points = timeline.map((bucket, index) => {
    const x = 20 + (index / Math.max(timeline.length - 1, 1)) * 600;
    const y = 98 - (bucket.packet_count / maximum) * 70;
    return `${x},${y}`;
  }).join(" ");
  return (
    <div className="chart-wrap">
      <svg
        className="pulse-chart"
        viewBox="0 0 640 130"
        role="img"
        aria-label={`Packet-count trend over ${formatDuration(duration)} of observed traffic`}
      >
        {[30, 60, 90].map((y) => (
          <line key={y} x1="20" y1={y} x2="620" y2={y} className="chart-gridline" />
        ))}
        <polyline
          points={points}
          fill="none"
          stroke="#84f4ee"
          strokeWidth="2.5"
          strokeLinejoin="round"
          strokeLinecap="round"
        />
        {timeline.map((bucket, index) => {
          const x = 20 + (index / Math.max(timeline.length - 1, 1)) * 600;
          const y = 98 - (bucket.packet_count / maximum) * 70;
          return <circle key={bucket.offset_seconds} cx={x} cy={y} r="2.5" className="chart-point" />;
        })}
      </svg>
      <div className="chart-axis">
        <span>First observed packet</span>
        <span>{formatNumber(timeline.length)} intervals</span>
        <span>{formatDuration(duration)} later</span>
      </div>
    </div>
  );
}

function TimingValue({ label, value, note }: { label: string; value: string; note: string }) {
  return <div className="timing-card"><span>{label}</span><strong>{value}</strong><small>{note}</small></div>;
}

function SettingsPage({
  ambient,
  setAmbient,
  reducedMotion,
  setReducedMotion,
  oled,
  selectedMenuIndex,
  selectedInterfaceName,
  interfaceSelectionNotice,
}: {
  ambient: boolean;
  setAmbient: (value: boolean) => void;
  reducedMotion: boolean;
  setReducedMotion: (value: boolean) => void;
  oled: ReturnType<typeof useOledCompanion>;
  selectedMenuIndex: number;
  selectedInterfaceName: string | null;
  interfaceSelectionNotice: string | null;
}) {
  const companionStatus = oled.status?.companion_status;
  return (
    <>
      <WindowPanel title="nyx-oled-companion" eyebrow="USB SERIAL / BACKEND-OWNED">
        <div className="panel-heading-row">
          <div>
            <h2>Physical companion</h2>
            <p className="panel-subtitle">A quick state display and navigation control, not a copy of the dashboard.</p>
          </div>
          <span className={`oled-connection ${oled.status?.connected ? "connected" : "offline"}`}>
            {oled.status?.connected ? "CONNECTED" : "DISCONNECTED"}
          </span>
        </div>
        <div className="oled-status-grid">
          <MiniMetric label="Serial port" value={`${oled.status?.port ?? "COM12"} · ${oled.status?.baud_rate ?? 115200} baud`} />
          <MiniMetric label="Current expression" value={oled.status?.expression ?? "SLEEPY"} />
          <MiniMetric label="Website bridge" value={oled.connectionState.toUpperCase()} />
          <MiniMetric
            label="Companion state"
            value={`${oled.status?.display_state ?? companionStatus?.state ?? "DISCONNECTED"} · ${companionStatus?.summary ?? "BACKEND LOST"}`}
          />
          <MiniMetric
            label="Packets · active/completed flows"
            value={`${formatNumber(companionStatus?.packets)} · ${formatNumber(companionStatus?.active_flows)}/${formatNumber(companionStatus?.completed_flows)}`}
          />
          <MiniMetric
            label="Significant alerts"
            value={formatNumber(companionStatus?.alerts)}
          />
          <MiniMetric
            label="Capture interface"
            value={selectedInterfaceName ?? "Not selected"}
          />
        </div>
        {interfaceSelectionNotice && (
          <p className="capture-message" role="status">{interfaceSelectionNotice}</p>
        )}
        {!oled.status?.connected && (
          <p className="capture-message">
            OLED unavailable; capture and analysis continue normally.
            {oled.status?.last_error ? ` ${oled.status.last_error}` : ""}
          </p>
        )}
        {oled.error && <p className="capture-message capture-error" role="alert">{oled.error}</p>}
        <div className="oled-expression-controls" aria-label="OLED expression controls">
          {([
            ["IDLE", "Idle"],
            ["CURIOUS", "Curious"],
            ["FOCUSED", "Focused"],
            ["SLEEPY", "Sleepy"],
            ["WAKE", "Wake"],
            ["ALERT", "Alert"],
            ["HAPPY", "Happy"],
            ["CONFUSED", "Confused"],
            ["EXCITED", "Excited"],
            ["LOVE", "Love"],
            ["SAD", "Sad"],
          ] as const satisfies ReadonlyArray<readonly [OledExpression, string]>).map(([expression, label]) => (
            <button
              className="button button-quiet"
              type="button"
              key={expression}
              onClick={() => void oled.setExpression(expression)}
            >
              {label}
            </button>
          ))}
        </div>
        <p className="panel-subtitle">
          Focused is expected while NYX is analyzing or stopping a capture. Use these controls to preview
          every expression supported by the OLED.
        </p>
      </WindowPanel>
      <WindowPanel title="oled-navigation.exe" eyebrow="OLED MENU / LAPTOP CONTROLS">
        <p className="panel-subtitle">
          These laptop controls operate the OLED menu only and never change the website page.
          Select an interface on the OLED to apply it to the capture interface picker without
          leaving this page.
        </p>
        <div className="oled-menu-options" role="list" aria-label="OLED menu options">
          {oledMenuItems.map((item, index) => (
            <div
              className={`button button-quiet oled-menu-option ${index === selectedMenuIndex ? "selected" : ""}`}
              role="listitem"
              key={item.action}
              aria-label={item.label}
              aria-current={index === selectedMenuIndex ? "true" : undefined}
            >
              {item.label}
            </div>
          ))}
        </div>
        <div className="oled-button-pad" role="group" aria-label="Laptop OLED buttons">
          <button type="button" className="button button-quiet" aria-label="OLED up" onClick={() => void oled.pressButton("UP")}>↑</button>
          <button type="button" className="button button-quiet" aria-label="OLED select" onClick={() => void oled.pressButton("SELECT")}>Select</button>
          <button type="button" className="button button-quiet" aria-label="OLED down" onClick={() => void oled.pressButton("DOWN")}>↓</button>
          <button type="button" className="button button-quiet" aria-label="OLED back" onClick={() => void oled.pressButton("BACK")}>Back</button>
        </div>
      </WindowPanel>
      <WindowPanel title="dream-console.cfg" eyebrow="LOCAL PRESENTATION OPTIONS">
        <div className="panel-heading-row">
          <div>
            <h2>Make the window yours</h2>
            <p className="panel-subtitle">These controls affect presentation only; start and stop network capture in Live monitor.</p>
          </div>
          <span className="tiny-label">LOCAL ONLY</span>
        </div>
        <div className="settings-list">
          <SettingToggle
            label="Cosmic ambience"
            description="Show background stars, glows, and cloud haze."
            value={ambient}
            onChange={setAmbient}
          />
          <SettingToggle
            label="Reduce motion"
            description="Disable floating and pulsing effects."
            value={reducedMotion}
            onChange={setReducedMotion}
          />
        </div>
      </WindowPanel>
      <WindowPanel title="source-info.txt" eyebrow="DATA AND PRIVACY">
        <div className="source-info">
          <span className="source-icon">✧</span>
          <div>
            <h3>Live capture and export-backed snapshots</h3>
            <p>
              The browser uses FastAPI for capture controls, live capture updates, and OLED commands.
              Historical pages read the generated JSON/CSV exports. The backend alone owns the USB
              serial port; the browser never opens COM12, and hardware errors do not stop packet analysis.
              Network payloads are not decrypted.
            </p>
          </div>
        </div>
      </WindowPanel>
    </>
  );
}

function SettingToggle({
  label,
  description,
  value,
  onChange,
}: {
  label: string;
  description: string;
  value: boolean;
  onChange: (value: boolean) => void;
}) {
  return (
    <div className="setting-row">
      <div><strong>{label}</strong><p>{description}</p></div>
      <button
        className={`toggle ${value ? "on" : ""}`}
        type="button"
        role="switch"
        aria-checked={value}
        aria-label={label}
        onClick={() => onChange(!value)}
      >
        <span />
      </button>
    </div>
  );
}

function EmptyNote({ children }: { children: ReactNode }) {
  return <div className="empty-note"><span>✧</span><p>{children}</p></div>;
}

function InspectionDrawer({
  selection,
  onClose,
  predictionHistory,
  captureId,
  onOpenFlow,
}: {
  selection: Selection;
  onClose: () => void;
  predictionHistory: IntelligenceEvent[];
  captureId?: string;
  onOpenFlow: (flowId: number) => void;
}) {
  const [packetDetails, setPacketDetails] = useState<PacketInspection | null>(null);
  const [packetDetailError, setPacketDetailError] = useState<string | null>(null);
  const [packetDetailLoading, setPacketDetailLoading] = useState(false);
  const [payloadRevealed, setPayloadRevealed] = useState(false);

  useEffect(() => {
    if (!selection || selection.kind !== "packet") {
      setPacketDetails(null);
      setPacketDetailError(null);
      setPayloadRevealed(false);
      return;
    }
    let active = true;
    setPacketDetails(null);
    setPacketDetailError(null);
    setPayloadRevealed(false);
    setPacketDetailLoading(true);
    getPacketInspection(
      selection.packetIndex,
      captureId,
    )
      .then((details) => {
        if (active) setPacketDetails(details);
      })
      .catch((requestError: unknown) => {
        if (active) {
          setPacketDetailError(
            requestError instanceof Error
              ? requestError.message
              : "Packet details could not be loaded.",
          );
        }
      })
      .finally(() => {
        if (active) setPacketDetailLoading(false);
      });
    return () => { active = false; };
  }, [selection, captureId]);

  useEffect(() => {
    if (!selection) return;
    const closeOnEscape = (event: KeyboardEvent) => {
      if (event.key === "Escape") onClose();
    };
    window.addEventListener("keydown", closeOnEscape);
    return () => window.removeEventListener("keydown", closeOnEscape);
  }, [selection, onClose]);

  if (!selection) return null;
  const event = selection.kind === "packet" ? selection.event : selection.prediction;
  const features = event?.supporting_features;
  const flow = selection.kind === "flow" ? selection.flow : undefined;
  const packetSource: Endpoint | undefined = packetDetails?.src_ip
    ? [packetDetails.src_ip, numberValue(packetDetails.src_port)]
    : undefined;
  const packetDestination: Endpoint | undefined = packetDetails?.dst_ip
    ? [packetDetails.dst_ip, numberValue(packetDetails.dst_port)]
    : undefined;
  const source: Endpoint | undefined = event?.source ?? packetSource ?? (
    flow ? [flow.source_ip, numberValue(flow.source_port)] : undefined
  );
  const destination: Endpoint | undefined = event?.destination ?? packetDestination ?? (
    flow ? [flow.destination_ip, numberValue(flow.destination_port)] : undefined
  );
  const flowId = selection.kind === "packet"
    ? packetDetails?.flow_id ?? selection.outcome?.flow_id
    : Number(flow?.flow_id);
  const scoreEntries = Object.entries(event?.probabilities ?? {})
    .map(([label, score]) => [label, numberValue(score)] as const)
    .sort((left, right) => right[1] - left[1]);
  const topScores = scoreEntries.slice(0, 3);
  const otherScore = scoreEntries.slice(3).reduce((sum, [, score]) => sum + score, 0);
  const uncertaintyLabel = event?.insufficient_evidence
    ? "Insufficient evidence"
    : event?.classification_status === "low_confidence"
      ? "Low confidence"
      : event?.classification_status === "ambiguous"
        ? "Ambiguous classification"
        : event?.classification_status === "unknown"
          ? "Unknown classification"
          : event?.classification_status === "classified"
            ? "Candidate classification"
            : selection.kind === "packet" && selection.outcome?.reason
              ? `No classification · ${selection.outcome.reason}`
              : "Classification unavailable";

  const fieldValue = (value: unknown) => {
    if (value == null) return "Not available";
    if (typeof value === "object") return JSON.stringify(value);
    return String(value);
  };

  return (
    <div className="drawer-backdrop" onMouseDown={(mouseEvent) => {
      if (mouseEvent.target === mouseEvent.currentTarget) onClose();
    }}>
      <aside className="inspection-drawer" role="dialog" aria-modal="true" aria-labelledby="drawer-title">
        <div className="drawer-titlebar">
          <span className="drawer-sparkle">✧</span>
          <div>
            <span className="section-eyebrow">{selection.kind === "packet" ? "PACKET OUTCOME DETAIL" : "FLOW DETAIL"}</span>
            <h2 id="drawer-title">{selection.kind === "packet" ? `Capture #${selection.packetIndex}` : `Flow ${flow?.flow_id}`}</h2>
          </div>
          <button className="icon-button close-button" aria-label="Close details" onClick={onClose}>×</button>
        </div>
        <div className="drawer-content">
          {selection.kind === "packet" && (
            <section className="drawer-section packet-inspection">
              <h3>Captured packet · original frame</h3>
              {packetDetailLoading && <p className="panel-subtitle">Reading packet layers from the retained PCAP…</p>}
              {packetDetailError && (
                <p className="capture-message" role="status">
                  Detailed packet data unavailable: {packetDetailError}
                </p>
              )}
              {packetDetails && (
                <>
                  <dl className="metadata-list">
                    <MetaRow label="Packet number / capture index" value={`${packetDetails.packet_number} / ${packetDetails.capture_packet_index}`} />
                    <MetaRow label="Capture timestamp" value={packetDetails.timestamp} />
                    <MetaRow label="Relative timestamp" value={packetDetails.relative_timestamp_seconds == null ? "Not available" : `${packetDetails.relative_timestamp_seconds.toFixed(6)} s`} />
                    <MetaRow label="Frame / captured length" value={`${formatNumber(packetDetails.frame_length)} / ${formatNumber(packetDetails.captured_length)} bytes`} />
                    <MetaRow label="Direction" value={packetDetails.traffic_direction ?? event?.traffic_direction ?? "Not recorded"} />
                    <MetaRow label="Associated flow" value={flowId == null ? "No tracked flow" : `F-${flowId}`} />
                  </dl>
                  {typeof flowId === "number" && (
                    <button className="button button-quiet packet-flow-link" onClick={() => onOpenFlow(flowId)}>
                      Open flow F-{flowId} in Flow Explorer
                    </button>
                  )}
                  <div className="protocol-tree">
                    {packetDetails.protocol_layers.map((layer, index) => (
                      <details key={`${layer.name}-${index}`} open={index === 0}>
                        <summary>{layer.name}</summary>
                        <dl className="metadata-list">
                          {Object.entries(layer.fields).map(([name, value]) => (
                            <MetaRow key={name} label={name.replace(/_/g, " ")} value={fieldValue(value)} />
                          ))}
                        </dl>
                      </details>
                    ))}
                  </div>
                  <div className="drawer-section">
                    <h3>Payload · {formatNumber(packetDetails.payload_length)} bytes</h3>
                    <p className="payload-classification">
                      {packetDetails.payload_kind === "encrypted_or_tls_handshake"
                        ? "TLS metadata/opaque encrypted data; no decryption performed."
                        : packetDetails.payload_kind === "readable_plaintext"
                          ? "Readable plaintext detected; sensitive HTTP headers are redacted."
                          : packetDetails.payload_kind === "no_transport_payload"
                            ? "No TCP/UDP payload was present."
                            : `${packetDetails.payload_kind.replace(/_/g, " ")}.`}
                    </p>
                    {packetDetails.payload_preview && (
                      <>
                        <button
                          className="button button-quiet"
                          onClick={() => setPayloadRevealed((revealed) => !revealed)}
                        >
                          {payloadRevealed ? "Hide bounded payload preview" : "Reveal bounded payload preview"}
                        </button>
                        {payloadRevealed && (
                          <div className="payload-preview">
                            <strong>HEX {packetDetails.payload_preview.truncated ? "· first 64 bytes" : ""}</strong>
                            <code>{packetDetails.payload_preview.hex}</code>
                            <strong>ASCII</strong>
                            <code>{packetDetails.payload_preview.ascii}</code>
                          </div>
                        )}
                      </>
                    )}
                  </div>
                </>
              )}
            </section>
          )}
          <div className="drawer-prediction">
            <span className="drawer-label">Observed prediction</span>
            <strong>{event?.predicted_communication_type ?? "No prediction record"}</strong>
            {event && <ConfidenceBadge category={event.confidence_category} insufficient={event.insufficient_evidence} />}
          </div>
          <div className="drawer-section uncertainty-section">
            <h3>{uncertaintyLabel}</h3>
            <p className="panel-subtitle">
              {event?.model_available === false
                ? "No trained classifier is available; no candidate scores are shown."
                : event?.confidence == null
                  ? "There is no model score for this packet or flow."
                  : `Highest model score ${(numberValue(event.confidence) * 100).toFixed(1)}%; scores are not calibrated probabilities.`}
            </p>
            {topScores.length > 0 && (
              <div className="candidate-scores">
                {topScores.map(([label, score]) => (
                  <div className="candidate-score" key={label}>
                    <span>{label}</span>
                    <strong>{(score * 100).toFixed(1)}% model score</strong>
                    <div className="meter-track"><span style={{ width: `${Math.min(100, Math.max(0, score * 100))}%` }} /></div>
                  </div>
                ))}
                {scoreEntries.length > 3 && (
                  <div className="candidate-score-other">
                    Other classes · {(otherScore * 100).toFixed(1)}% combined model score
                  </div>
                )}
              </div>
            )}
          </div>
          <div className="endpoint-card">
            <span className="drawer-label">First-observed packet direction</span>
            <div>{endpointText(source)} <span>→</span> {endpointText(destination)}</div>
            <small>{event?.protocol ?? flow?.protocol ?? "Unknown protocol"} · direction {event?.traffic_direction ?? "not recorded"}</small>
          </div>
          <div className="drawer-metrics">
            <MiniMetric label="Packets" value={formatNumber(features?.packet_count ?? flow?.packet_count)} />
            <MiniMetric label="Bytes" value={formatBytes(features?.total_bytes ?? flow?.total_bytes)} />
            <MiniMetric label="Duration" value={formatDuration(features?.duration_seconds ?? flow?.duration_seconds)} />
            <MiniMetric label="Model score" value={event?.confidence == null ? "Unavailable" : `${(numberValue(event.confidence) * 100).toFixed(1)}%`} />
          </div>
          {event?.supporting_evidence && event.supporting_evidence.length > 0 && (
            <div className="drawer-section">
              <h3>Supporting observations</h3>
              <ul className="drawer-evidence">{event.supporting_evidence.map((item) => <li key={item}>{item}</li>)}</ul>
            </div>
          )}
          {event?.conflicting_evidence && event.conflicting_evidence.length > 0 && (
            <div className="drawer-section uncertainty-section">
              <h3>Uncertainty</h3>
              <ul className="drawer-evidence">{event.conflicting_evidence.map((item) => <li key={item}>{item}</li>)}</ul>
            </div>
          )}
          {predictionHistory.length > 0 && (
            <div className="drawer-section">
              <h3>Prediction history · {predictionHistory.length} observations</h3>
              <ul className="prediction-history">
                {predictionHistory.slice(-8).reverse().map((entry, index) => (
                  <li key={`${entry.supporting_features?.last_packet_timestamp ?? entry.flow_id}-${index}`}>
                    <span>{formatTimestamp(entry.supporting_features?.last_packet_timestamp)}</span>
                    <strong>{entry.predicted_communication_type ?? "Unknown"}</strong>
                    <ConfidenceBadge
                      category={entry.confidence_category}
                      insufficient={entry.insufficient_evidence}
                    />
                  </li>
                ))}
              </ul>
            </div>
          )}
          <div className="drawer-section">
            <h3>Available flow metadata</h3>
            <dl className="metadata-list">
              <MetaRow label="First packet" value={String(featureValue(features, "first_packet_timestamp") ?? flow?.first_packet_timestamp ?? "Not recorded")} />
              <MetaRow label="Last packet" value={String(featureValue(features, "last_packet_timestamp") ?? flow?.last_packet_timestamp ?? "Not recorded")} />
              <MetaRow label="Inbound bytes" value={formatBytes(featureValue(features, "inbound_bytes") ?? flow?.inbound_bytes)} />
              <MetaRow label="Outbound bytes" value={formatBytes(featureValue(features, "outbound_bytes") ?? flow?.outbound_bytes)} />
              <MetaRow label="Service indication" value={event?.identified_service?.service ?? "Not recorded"} />
              <MetaRow label="Evidence status" value={event?.insufficient_evidence ? "Insufficient evidence" : "Observable metadata only"} />
            </dl>
          </div>
          <p className="drawer-caveat">Only a bounded, intentional payload preview is shown. Sensitive HTTP authentication/cookie headers are redacted; encrypted content is never decrypted. The original PCAP may contain sensitive data.</p>
        </div>
      </aside>
    </div>
  );
}

function MiniMetric({ label, value }: { label: string; value: string }) {
  return <div className="mini-metric"><span>{label}</span><strong>{value}</strong></div>;
}

function MetaRow({ label, value }: { label: string; value: string }) {
  return <div className="meta-row"><dt>{label}</dt><dd>{value}</dd></div>;
}

function App() {
  const [page, setPage] = useState<PageId>(pageFromHash);
  const [data, setData] = useState<CaptureExports | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selection, setSelection] = useState<Selection>(null);
  const [query, setQuery] = useState("");
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [ambient, setAmbient] = useState(true);
  const [reducedMotion, setReducedMotion] = useState(false);
  const [oledSelectedPage, setOledSelectedPage] = useState<PageId>("overview");
  const [oledMenuIndex, setOledMenuIndex] = useState(0);
  const [selectedCaptureInterfaceId, setSelectedCaptureInterfaceId] = useState("");
  const [interfaceSelectionNotice, setInterfaceSelectionNotice] = useState<string | null>(null);
  const oledSelectedIndex = useRef(0);
  const onCaptureCompleted = useCallback((results: CaptureExports) => {
    setData(results);
    setError(null);
  }, []);
  const onPcapImported = useCallback((results: CaptureExports) => {
    setData(results);
    setError(null);
    setSelection(null);
  }, []);
  const capture = useCaptureSession(onCaptureCompleted);
  const oled = useOledCompanion();
  const availableCaptureInterfaces = useMemo(
    () => capture.interfaces.filter((networkInterface) => networkInterface.available),
    [capture.interfaces],
  );
  const selectedCaptureInterface = availableCaptureInterfaces.find(
    (networkInterface) => networkInterface.id === selectedCaptureInterfaceId,
  );
  const oledInterfaceOptions = useMemo(
    () => availableCaptureInterfaces.map(({ id, name }) => ({ id, name })),
    [availableCaptureInterfaces],
  );

  const outcomeRows = useMemo(() => (data ? makeOutcomeRows(data) : []), [data]);
  const activePage = navigation.find((item) => item.id === page) ?? navigation[0];
  const isCaptureActive = ["STARTING", "RUNNING", "STOPPING", "PROCESSING"].includes(
    capture.status?.state ?? "",
  );
  const isCaptureProcessing = capture.status?.state === "PROCESSING";

  useEffect(() => {
    if (selectedCaptureInterface) return;
    setSelectedCaptureInterfaceId(availableCaptureInterfaces[0]?.id ?? "");
  }, [availableCaptureInterfaces, selectedCaptureInterface]);

  useEffect(() => {
    if (!oled.status?.connected) return;
    void oled.setInterfaceOptions(
      oledInterfaceOptions,
      selectedCaptureInterfaceId || null,
    );
  }, [
    oled.status?.connected,
    oled.setInterfaceOptions,
    oledInterfaceOptions,
    selectedCaptureInterfaceId,
  ]);

  useEffect(() => {
    const selectionEvent = oled.interfaceSelectionEvent;
    if (!selectionEvent) return;
    const selectedInterface = availableCaptureInterfaces.find(
      (networkInterface) => networkInterface.id === selectionEvent.interfaceId,
    );
    if (!selectedInterface) {
      setInterfaceSelectionNotice(
        `${selectionEvent.name} is no longer an available capture interface.`,
      );
      return;
    }
    setSelectedCaptureInterfaceId(selectedInterface.id);
    setInterfaceSelectionNotice(`${selectedInterface.name} selected for the next capture.`);
  }, [availableCaptureInterfaces, oled.interfaceSelectionEvent?.sequence]);

  useEffect(() => {
    const previousScrollRestoration = window.history.scrollRestoration;
    window.history.scrollRestoration = "manual";
    window.scrollTo(0, 0);
    return () => {
      window.history.scrollRestoration = previousScrollRestoration;
    };
  }, []);

  useEffect(() => {
    const syncHash = () => {
      const nextPage = pageFromHash();
      setPage(nextPage);
      const selectedIndex = navigation.findIndex((item) => item.id === nextPage);
      if (selectedIndex >= 0) {
        setOledSelectedPage(nextPage);
      }
    };
    window.addEventListener("hashchange", syncHash);
    return () => window.removeEventListener("hashchange", syncHash);
  }, []);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    loadCaptureExports()
      .then((exports) => {
        if (!cancelled) {
          setData(exports);
          setError(null);
        }
      })
      .catch((loadError: unknown) => {
        if (!cancelled) {
          setError(loadError instanceof Error ? loadError.message : "Capture exports could not be loaded.");
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => { cancelled = true; };
  }, []);

  const navigate = useCallback((nextPage: PageId) => {
    setPage(nextPage);
    setQuery("");
    setMobileNavOpen(false);
    const selectedIndex = navigation.findIndex((item) => item.id === nextPage);
    if (selectedIndex >= 0) {
      setOledSelectedPage(nextPage);
    }
    if (window.location.hash !== `#${nextPage}`) window.location.hash = nextPage;
  }, []);

  useEffect(() => {
    const button = oled.buttonEvent?.button;
    if (button !== "UP" && button !== "DOWN") return;
    if (button === "UP" || button === "DOWN") {
      const direction = button === "UP" ? -1 : 1;
      const nextIndex = (
        oledSelectedIndex.current + direction + oledMenuItems.length
      ) % oledMenuItems.length;
      oledSelectedIndex.current = nextIndex;
      setOledMenuIndex(nextIndex);
    }
  }, [oled.buttonEvent?.sequence]);

  useEffect(() => {
    const action = oled.menuActionEvent?.action;
    if (!action) return;
    const menuIndex = oledMenuItems.findIndex((item) => item.action === action);
    if (menuIndex < 0) return;
    oledSelectedIndex.current = menuIndex;
    setOledMenuIndex(menuIndex);
  }, [oled.menuActionEvent?.sequence]);

  const pageContent = () => {
    if (page === "devices") return <DevicesPage />;
    if (loading) {
      return <WindowPanel title="opening-window.exe" eyebrow="READING EXPORTED SNAPSHOTS"><EmptyNote>Loading capture exports…</EmptyNote></WindowPanel>;
    }
    if (error || !data) {
      return (
        <WindowPanel title="snapshot-not-found.txt" eyebrow="EXPORT SOURCE UNAVAILABLE">
          <div className="error-state">
            <span>✦</span>
            <h2>Could not open this capture snapshot.</h2>
            <p>{error ?? "No export data is available."} The UI reads summary.json, flows.csv, final_flow_predictions.json, prediction_outcomes.json, intelligence.json, and alerts.csv.</p>
            <p>Generate exports with the NYX Python capture CLI, then reload this page.</p>
            <PcapImportControl onImported={onPcapImported} />
          </div>
        </WindowPanel>
      );
    }

    switch (page) {
      case "overview":
        return <OverviewPage data={data} navigate={navigate} capture={capture} />;
      case "monitor":
        return (
          <MonitorPage
            data={data}
            capture={capture}
            selectedInterfaceId={selectedCaptureInterfaceId}
            onSelectedInterfaceChange={(interfaceId) => {
              setSelectedCaptureInterfaceId(interfaceId);
              setInterfaceSelectionNotice(null);
            }}
            interfaceSelectionNotice={interfaceSelectionNotice}
            onImported={onPcapImported}
            onSelectPacket={(packetIndex) => setSelection({
              kind: "packet",
              packetIndex,
            })}
          />
        );
      case "packets":
        return (
          <PacketExplorer
            data={data}
            rows={outcomeRows}
            query={query}
            setQuery={setQuery}
            onSelect={(event, outcome) => setSelection({
              kind: "packet",
              packetIndex: outcome.capture_packet_index,
              event,
              outcome,
            })}
          />
        );
      case "flows":
        return (
          <FlowExplorer
            data={data}
            query={query}
            setQuery={setQuery}
            onSelect={(flow, prediction) => setSelection({ kind: "flow", flow, prediction })}
          />
        );
      case "intelligence":
        return <IntelligencePage data={data} />;
      case "alerts":
        return <AlertsPage data={data} />;
      case "analytics":
        return <AnalyticsPage data={data} />;
      case "settings":
        return (
          <SettingsPage
            ambient={ambient}
            setAmbient={setAmbient}
            reducedMotion={reducedMotion}
            setReducedMotion={setReducedMotion}
            oled={oled}
            selectedMenuIndex={oledMenuIndex}
            selectedInterfaceName={selectedCaptureInterface?.name ?? null}
            interfaceSelectionNotice={interfaceSelectionNotice}
          />
        );
    }
  };

  return (
    <div className={`universe ${ambient ? "" : "ambience-off"} ${reducedMotion ? "reduce-motion" : ""}`}>
      <div className="cosmic-sky" aria-hidden="true">
        <div className="nebula nebula-pink" />
        <div className="nebula nebula-cyan" />
        <div className="planet planet-orbit-one" />
        <div className="planet planet-orbit-two" />
        <div className="star-field" />
        <div className="cloud-bank cloud-bank-left" />
        <div className="cloud-bank cloud-bank-right" />
        <span className="float-symbol symbol-sparkle">✦</span>
        <span className="float-symbol symbol-diamond">◇</span>
        <span className="float-symbol symbol-cross">✧</span>
      </div>
      <div className="desktop-frame">
        <div className="app-titlebar">
          <div className="app-titlebar-left">
            <span className="brand-mark">✦</span>
            <span className="brand-name">NYX</span>
            <span className="titlebar-divider">/</span>
            <span className="titlebar-subtitle">NETWORK DREAMSCAPE</span>
          </div>
          <div className="app-titlebar-right">
            <span className={`titlebar-oled ${oled.status?.connected ? "connected" : "offline"}`}>
              OLED {oled.status?.connected ? "CONNECTED" : "OFFLINE"}
            </span>
            <span className={`titlebar-state ${isCaptureActive ? "titlebar-live" : ""}`}>
              <i /> {isCaptureActive
                ? "LIVE CAPTURE"
                : capture.connectionState === "connected"
                  ? "EXPORT SNAPSHOT"
                  : `BACKEND ${capture.connectionState.toUpperCase()}`}
            </span>
            <div className="window-controls" aria-hidden="true"><span>−</span><span>□</span><span>×</span></div>
          </div>
        </div>
        <div className="app-layout">
          <aside className={`sidebar ${mobileNavOpen ? "sidebar-open" : ""}`}>
            <div className="sidebar-brand">
              <div className="sidebar-orbit"><span>✦</span></div>
              <div><strong>NYX</strong><small>observe the unseen</small></div>
            </div>
            <div className="sidebar-section-label">DREAMSPACE</div>
            <nav aria-label="Main navigation">
              {navigation.map((item) => (
                <a
                  key={item.id}
                  href={`#${item.id}`}
                  className={`nav-link ${page === item.id ? "active" : ""} ${oledSelectedPage === item.id ? "oled-selected" : ""}`}
                  aria-current={page === item.id ? "page" : undefined}
                  onClick={() => {
                    navigate(item.id);
                  }}
                >
                  <span className="nav-glyph" aria-hidden="true">{item.glyph}</span>
                  <span>{item.label}</span>
                  {item.id === "alerts" && data && data.alerts.length > 0 && (
                    <span className="nav-count">{data.alerts.length}</span>
                  )}
                  {page === item.id && <span className="nav-active-star" aria-hidden="true">✦</span>}
                </a>
              ))}
            </nav>
            <div className="sidebar-spacer" />
            <div className="sidebar-capture-card">
              <span className="capture-orb">◉</span>
              <div>
                <strong>Capture archive</strong>
                <small>{data ? formatNumber(data.summary.total_packets) : "—"} packets in view</small>
              </div>
              <SnapshotTag />
            </div>
            <div className="sidebar-footer">NYX <span>·</span> Network-Intelligence-and-eXploration-System</div>
          </aside>

          <main className="main-window">
            <header className="main-toolbar">
              <button
                className="mobile-menu-button"
                aria-label={mobileNavOpen ? "Close navigation" : "Open navigation"}
                aria-expanded={mobileNavOpen}
                onClick={() => setMobileNavOpen((open) => !open)}
              >
                {mobileNavOpen ? "×" : "☰"}
              </button>
              <div className="breadcrumb">
                <span>NYX</span><i>/</i><strong>{activePage.label.toUpperCase()}</strong>
              </div>
              <div className="toolbar-actions">
                <span className={`oled-toolbar-status ${oled.status?.connected ? "connected" : "offline"}`}>
                  OLED {oled.status?.connected ? "online" : "offline"}
                </span>
                <SnapshotTag label={
                  isCaptureProcessing
                    ? "FINALIZING"
                    : isCaptureActive
                    ? "LIVE CAPTURE"
                    : capture.connectionState === "connected"
                      ? "EXPORT SNAPSHOT"
                      : "BACKEND OFFLINE"
                } />
                <button className="refresh-button" onClick={() => window.location.reload()} title="Reload exports">
                  <span aria-hidden="true">↻</span><span className="refresh-text">Refresh exports</span>
                </button>
              </div>
            </header>
            <div className="snapshot-disclaimer">
              <span className="disclaimer-star">✧</span>
              <span>
                {isCaptureActive
                  ? isCaptureProcessing
                    ? `Capture stopped · ${formatNumber(capture.status?.packet_count)} packets analyzed so far · service ${capture.connectionState}`
                    : `Live capture · ${formatNumber(capture.status?.packet_count)} packets observed · service ${capture.connectionState}`
                  : capture.connectionState !== "connected"
                    ? `Backend ${capture.connectionState} · showing exported snapshot · latest generated ${formatTimestamp(data?.summary.capture_end)}`
                    : `Completed capture snapshot · latest generated ${formatTimestamp(data?.summary.capture_end)}`}
              </span>
              <a href="#settings" onClick={() => navigate("settings")}>Data source info</a>
            </div>
            <div className="page-heading">
              <div>
                <div className="section-eyebrow">◌ NYX / {activePage.label.toUpperCase()}</div>
                <h1>{activePage.label}</h1>
              </div>
              <span className="heading-decoration" aria-hidden="true">✧</span>
            </div>
            <div className="page-content">{pageContent()}</div>
            <footer className="main-footer">
              <span>✦ NYX / NETWORK INTELLIGENCE</span>
              <span>METADATA ONLY <i>·</i> PAYLOAD NOT DECRYPTED</span>
            </footer>
          </main>
        </div>
      </div>
      {mobileNavOpen && <button className="mobile-nav-scrim" aria-label="Close navigation" onClick={() => setMobileNavOpen(false)} />}
      <div className="cloud-foreground" aria-hidden="true" />
      <InspectionDrawer
        selection={selection}
        onClose={() => setSelection(null)}
        captureId={data?.sourceType === "offline"
          ? data.captureId
          : capture.status?.session_id ?? data?.captureId}
        onOpenFlow={(flowId) => {
          setSelection(null);
          navigate("flows");
          setQuery(String(flowId));
        }}
        predictionHistory={
          selection
            ? data?.intelligence.filter((event) => event.flow_id === (
                selection.kind === "packet"
                  ? selection.event?.flow_id ?? selection.outcome?.flow_id
                  : Number(selection.flow.flow_id)
              )) ?? []
            : []
        }
      />
    </div>
  );
}

export default App;
