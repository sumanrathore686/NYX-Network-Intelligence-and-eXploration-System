import { useEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";
import {
  getDevice,
  getDevices,
} from "./devicesApi";
import type {
  DeviceDestination,
  DeviceInventoryItem,
  DeviceInventoryResponse,
  DeviceProfile,
} from "./devicesApi";

function formatBytes(value: number): string {
  if (value < 1024) return `${new Intl.NumberFormat("en-US").format(value)} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let amount = value / 1024;
  let unitIndex = 0;
  while (amount >= 1024 && unitIndex < units.length - 1) {
    amount /= 1024;
    unitIndex += 1;
  }
  return `${amount.toFixed(amount < 10 ? 2 : 1)} ${units[unitIndex]}`;
}

function formatTimestamp(value: string | null | undefined): string {
  if (!value) return "Not recorded";
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toLocaleString();
}

function WindowPanel({
  title,
  children,
  className = "",
}: {
  title: string;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={`window-panel device-panel ${className}`}>
      <header className="panel-titlebar">
        <div className="panel-controls" aria-hidden="true">
          <span /><span /><span />
        </div>
        <span className="panel-window-name">{title}</span>
        <span className="panel-window-mark" aria-hidden="true">✦</span>
      </header>
      <div className="panel-body">{children}</div>
    </section>
  );
}

function DeviceStats({ device }: { device: DeviceProfile }) {
  return (
    <div className="device-stats-grid">
      <article className="device-stat-card">
        <span>Packets</span><strong>{device.packet_count.toLocaleString()}</strong>
      </article>
      <article className="device-stat-card">
        <span>Observed bytes</span><strong>{formatBytes(device.total_bytes)}</strong>
      </article>
      <article className="device-stat-card">
        <span>Upload / sent</span><strong>{formatBytes(device.bytes_sent)}</strong>
      </article>
      <article className="device-stat-card">
        <span>Download / received</span><strong>{formatBytes(device.bytes_received)}</strong>
      </article>
      <article className="device-stat-card">
        <span>Average packet</span><strong>{formatBytes(device.average_packet_size)}</strong>
      </article>
      <article className="device-stat-card">
        <span>Observed flows</span>
        <strong>{device.observed_flow_count.toLocaleString()}</strong>
        <small>{device.active_flow_count} open · {device.completed_flow_count} completed</small>
      </article>
    </div>
  );
}

function DestinationRows({ destinations }: { destinations: DeviceDestination[] }) {
  if (!destinations.length) {
    return <p className="device-empty-note">No communication destinations were recorded.</p>;
  }
  return (
    <div className="device-destination-list">
      {destinations.map((destination) => (
        <article className="device-destination" key={destination.ip}>
          <div className="device-destination-title">
            <strong>{destination.hostname || destination.ip}</strong>
            <span>{destination.scope === "local_network" ? "LOCAL NETWORK" : "OUTSIDE OBSERVED NETWORK"}</span>
          </div>
          {destination.hostname && <code>{destination.ip}</code>}
          <div className="device-destination-meta">
            <span>{destination.packet_count.toLocaleString()} packets</span>
            <span>{formatBytes(destination.bytes)}</span>
            {destination.ports.length > 0 && <span>Ports {destination.ports.join(", ")}</span>}
            <span>{Object.keys(destination.protocols).join(" / ") || "Protocol unavailable"}</span>
            <span>Service indicators: {Object.keys(destination.services).join(", ") || "none"}</span>
          </div>
        </article>
      ))}
    </div>
  );
}

function DeviceDetail({ device }: { device: DeviceProfile }) {
  const maxActivity = Math.max(
    1,
    ...device.activity.map((row) => row.total_bytes),
  );
  return (
    <div className="device-detail-stack">
      <WindowPanel title="DEVICE OVERVIEW" className="device-overview-panel">
        <div className="panel-heading-row">
          <div>
            <h2>{device.identifier}</h2>
            <p className="panel-subtitle">
              {device.ip_addresses.join(" · ") || "No IP address observed"}
              {device.mac_addresses.length > 0 && ` · ${device.mac_addresses.join(" · ")}`}
            </p>
          </div>
          <span className={`device-status-badge status-${device.activity_status}`}>
            {device.activity_status.replaceAll("_", " ")}
          </span>
        </div>
        <p className="device-identity-note">
          Network identifiers only · {device.identification_status.replaceAll("_", " ")} ·
          no device model or owner is inferred.
        </p>
        <DeviceStats device={device} />
        <div className="device-seen-row">
          <span>First observed <strong>{formatTimestamp(device.first_seen)}</strong></span>
          <span>Last observed <strong>{formatTimestamp(device.last_seen)}</strong></span>
          <span>Capture sessions <strong>{device.capture_count}</strong></span>
        </div>
      </WindowPanel>

      <div className="device-detail-grid">
        <WindowPanel title="ACTIVITY TIMELINE">
          <p className="panel-subtitle">
            Recorded minute buckets · bar height represents captured packet bytes.
          </p>
          {device.activity.length === 0 ? (
            <p className="device-empty-note">No historical activity timeline is available.</p>
          ) : (
            <div className="device-timeline" aria-label="Device activity timeline">
              {device.activity.map((point) => (
                <div
                  className="device-timeline-point"
                  key={`${point.capture_id ?? "live"}-${point.bucket_start}`}
                  aria-label={`${formatTimestamp(point.first_seen)}: ${point.packet_count} packets, ${formatBytes(point.total_bytes)}`}
                  title={`${formatTimestamp(point.first_seen)} · ${point.packet_count} packets · ${formatBytes(point.total_bytes)}`}
                >
                  <span
                    className="device-timeline-bar"
                    style={{ height: `${Math.max(4, (point.total_bytes / maxActivity) * 100)}%` }}
                  />
                </div>
              ))}
            </div>
          )}
          {device.activity.length > 0 && (
            <div className="device-timeline-labels">
              <span>{formatTimestamp(device.activity[0].first_seen)}</span>
              <span>{formatTimestamp(device.activity[device.activity.length - 1].last_seen)}</span>
            </div>
          )}
        </WindowPanel>

        <WindowPanel title="HISTORICAL BASELINE">
          <div className={`device-baseline-state baseline-${device.baseline.status}`}>
            {device.baseline.status === "available" ? "Baseline available" : "Insufficient history"}
          </div>
          <p className="panel-subtitle">
            {device.baseline.sample_count} prior session(s) · {device.baseline.minimum_samples} required
          </p>
          <dl className="device-baseline-list">
            <div><dt>Typical packets / capture</dt><dd>{device.baseline.average_packets_per_capture?.toFixed(1) ?? "Not available"}</dd></div>
            <div><dt>Typical bytes / capture</dt><dd>{device.baseline.average_bytes_per_capture === null ? "Not available" : formatBytes(device.baseline.average_bytes_per_capture)}</dd></div>
            <div><dt>Typical destinations / capture</dt><dd>{device.baseline.average_destinations_per_capture?.toFixed(1) ?? "Not available"}</dd></div>
            <div><dt>Observed packet rate</dt><dd>{device.baseline.average_packet_rate_per_second === null ? "Not available" : `${device.baseline.average_packet_rate_per_second.toFixed(2)} packets/s`}</dd></div>
          </dl>
        </WindowPanel>
      </div>

      <WindowPanel title="COMMUNICATION DESTINATIONS">
        <p className="panel-subtitle">
          Addresses and names are shown only when observed in captured DNS answers.
          A port or service indicator does not prove which application was used.
        </p>
        <DestinationRows destinations={device.destinations} />
      </WindowPanel>

      <div className="device-detail-grid">
        <WindowPanel title="OBSERVED SERVICES & PREDICTIONS">
          <div className="device-observed-groups">
            <div>
              <strong>Protocols</strong>
              {Object.entries(device.protocol_distribution).map(([name, count]) => (
                <span key={name}>{name} · {count}</span>
              ))}
            </div>
            <div>
              <strong>Service indicators</strong>
              {Object.entries(device.service_distribution).map(([name, count]) => (
                <span key={name}>{name} · {count}</span>
              ))}
            </div>
            <div>
              <strong>Classifier outputs</strong>
              {Object.entries(device.communication_type_distribution).map(([name, count]) => (
                <span key={name}>{name} · {count}</span>
              ))}
              {device.prediction_events.map((event, index) => (
                <small key={`${String(event.flow_id)}-${index}`}>
                  Flow {String(event.flow_id ?? "unknown")} · confidence {
                    typeof event.confidence === "number"
                      ? `${(event.confidence * 100).toFixed(0)}%`
                      : "not recorded"
                  } · {event.insufficient_evidence ? "insufficient evidence" : "model output"}
                </small>
              ))}
            </div>
          </div>
          <p className="device-identity-note">
            Classifier labels describe observed flow patterns and are not definitive
            application identities.
          </p>
        </WindowPanel>

        <WindowPanel title="DEVICE INTELLIGENCE">
          <div className="device-insight-list">
            {device.insights.map((insight, index) => (
              <article className="device-insight" key={`${insight.status}-${index}`}>
                <div className="device-insight-title">
                  <strong>{insight.what_changed}</strong>
                  <span>{insight.severity}</span>
                </div>
                <p>{insight.observed}</p>
                <p>{insight.why_flagged}</p>
                <small>
                  {formatTimestamp(insight.occurred_at)} · evidence confidence: {insight.confidence}
                </small>
                {insight.limitations.map((limitation) => (
                  <small key={limitation}>{limitation}</small>
                ))}
              </article>
            ))}
          </div>
          {device.alerts.length > 0 && (
            <div className="device-existing-alerts">
              <strong>Recorded NYX alerts</strong>
              {device.alerts.map((alert, index) => (
                <p key={`${String(alert.type)}-${index}`}>
                  {String(alert.severity ?? "INFO")} · {String(alert.description ?? alert.type)}
                </p>
              ))}
            </div>
          )}
        </WindowPanel>
      </div>
    </div>
  );
}

export default function DevicesPage() {
  const [inventory, setInventory] = useState<DeviceInventoryResponse | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [selectedDevice, setSelectedDevice] = useState<DeviceProfile | null>(null);
  const [query, setQuery] = useState("");
  const [activityFilter, setActivityFilter] = useState("all");
  const [sortBy, setSortBy] = useState("traffic");
  const [loading, setLoading] = useState(true);
  const [detailLoading, setDetailLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    let requestInFlight = false;
    const refresh = async () => {
      if (requestInFlight) return;
      requestInFlight = true;
      try {
        const result = await getDevices();
        if (active) {
          setInventory(result);
          setError(null);
        }
      } catch (requestError) {
        if (active) {
          setError(
            requestError instanceof Error
              ? requestError.message
              : "Device inventory could not be loaded.",
          );
        }
      } finally {
        requestInFlight = false;
        if (active) setLoading(false);
      }
    };
    void refresh();
    const timer = window.setInterval(() => { void refresh(); }, 5000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, []);

  useEffect(() => {
    if (!selectedId) {
      setSelectedDevice(null);
      return;
    }
    let active = true;
    setDetailLoading(true);
    getDevice(selectedId)
      .then((device) => {
        if (active) setSelectedDevice(device);
      })
      .catch((requestError: unknown) => {
        if (active) {
          setError(
            requestError instanceof Error
              ? requestError.message
              : "Device details could not be loaded.",
          );
        }
      })
      .finally(() => {
        if (active) setDetailLoading(false);
      });
    return () => { active = false; };
  }, [selectedId, inventory?.devices]);

  const devices = useMemo(() => {
    const filtered = (inventory?.devices ?? []).filter((device) => {
      const searchable = [
        device.identifier,
        ...device.ip_addresses,
        ...device.mac_addresses,
      ].join(" ").toLowerCase();
      const matchesQuery = searchable.includes(query.trim().toLowerCase());
      const matchesActivity = activityFilter === "all"
        || device.activity_status === activityFilter
        || device.presence_status === activityFilter;
      return matchesQuery && matchesActivity;
    });
    return filtered.sort((left, right) => {
      if (sortBy === "last_seen") {
        return (right.last_seen ?? "").localeCompare(left.last_seen ?? "");
      }
      if (sortBy === "name") return left.identifier.localeCompare(right.identifier);
      return right.total_bytes - left.total_bytes;
    });
  }, [activityFilter, inventory, query, sortBy]);

  const selectDevice = (device: DeviceInventoryItem) => {
    setSelectedId(device.device_id);
    setError(null);
  };

  return (
    <div className="devices-page">
      <section className="devices-intro">
        <div>
          <div className="section-eyebrow">◌ OBSERVED NETWORK / DEVICE PROFILES</div>
          <h2>Devices in the Dreamspace</h2>
          <p>
            Network endpoints found in NYX captures, their measured traffic,
            destinations and changes against recorded history.
          </p>
        </div>
        <span className="device-count-orb">
          <strong>{inventory?.summary.total_observed_devices ?? 0}</strong>
          <small>OBSERVED</small>
        </span>
      </section>

      {loading && !inventory && (
        <div className="device-state" role="status">Reading observed device records…</div>
      )}
      {error && (
        <div className="device-error" role="alert">
          <span>{error}</span>
          <button type="button" onClick={() => {
            setLoading(true);
            getDevices()
              .then((result) => {
                setInventory(result);
                setError(null);
              })
              .catch((retryError: unknown) => {
                setError(retryError instanceof Error ? retryError.message : "Device inventory could not be loaded.");
              })
              .finally(() => setLoading(false));
          }}>Retry</button>
        </div>
      )}

      {inventory && (
        <>
          <div className="device-network-summary">
            <article><span>Currently observed</span><strong>{inventory.summary.currently_active_devices}</strong></article>
            <article><span>Changed activity</span><strong>{inventory.summary.changed_activity_devices}</strong></article>
            <article><span>Unusual activity</span><strong>{inventory.summary.unusual_activity_devices}</strong></article>
            <article><span>Observed endpoint bytes</span><strong>{formatBytes(inventory.summary.total_device_bytes)}</strong></article>
            <article>
              <span>Most active</span>
              <strong>{inventory.summary.most_active_device?.identifier ?? "No device data"}</strong>
            </article>
          </div>
          <p className="device-identity-note">{inventory.summary.traffic_total_note}</p>
          {inventory.summary.recently_discovered_devices.length > 0 && (
            <section className="device-recently-discovered" aria-label="Recently discovered devices">
              <span>RECENTLY DISCOVERED</span>
              <div>
                {inventory.summary.recently_discovered_devices.map((recent) => (
                  <button
                    type="button"
                    key={recent.device_id}
                    aria-label={`Open recently discovered device ${recent.identifier}`}
                    onClick={() => setSelectedId(recent.device_id)}
                  >
                    <strong>{recent.identifier}</strong>
                    <small>First observed {formatTimestamp(recent.first_seen)}</small>
                  </button>
                ))}
              </div>
            </section>
          )}

          <div className="device-controls">
            <label>
              <span>Search observed identifiers</span>
              <input
                type="search"
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                placeholder="IP address or MAC"
              />
            </label>
            <label>
              <span>Activity</span>
              <select value={activityFilter} onChange={(event) => setActivityFilter(event.target.value)}>
                <option value="all">All activity</option>
                <option value="active">Currently observed</option>
                <option value="normal">Normal</option>
                <option value="changed_activity">Changed activity</option>
                <option value="unusual_activity">Unusual activity</option>
                <option value="insufficient_history">Insufficient history</option>
              </select>
            </label>
            <label>
              <span>Sort by</span>
              <select value={sortBy} onChange={(event) => setSortBy(event.target.value)}>
                <option value="traffic">Most traffic</option>
                <option value="last_seen">Recently observed</option>
                <option value="name">Identifier</option>
              </select>
            </label>
          </div>

          {devices.length === 0 ? (
            <div className="device-state">
              <span aria-hidden="true">✧</span>
              <strong>{inventory.devices.length === 0 ? "No devices observed yet" : "No matching devices"}</strong>
              <p>
                {inventory.devices.length === 0
                  ? "Start a live capture on a network interface to build an inventory from actual observed packets."
                  : "Try another search or activity filter."}
              </p>
            </div>
          ) : (
            <div className="device-workspace">
              <WindowPanel title={`DEVICE INVENTORY · ${devices.length}`}>
                <div className="device-inventory-list">
                  {devices.map((device) => (
                    <button
                      type="button"
                      className={`device-inventory-card ${selectedId === device.device_id ? "selected" : ""}`}
                      key={device.device_id}
                      aria-label={`Select device ${device.identifier}`}
                      aria-pressed={selectedId === device.device_id}
                      onClick={() => selectDevice(device)}
                    >
                      <span className="device-card-orbit" aria-hidden="true">◉</span>
                      <span className="device-card-content">
                        <strong>{device.identifier}</strong>
                        <small>{device.ip_addresses.join(" · ") || "IP unavailable"}</small>
                        <small>{device.mac_addresses.join(" · ") || "MAC unavailable"}</small>
                        <span className="device-card-meta">
                          {formatBytes(device.total_bytes)} · {device.destination_count} destinations
                        </span>
                      </span>
                      <span className={`device-status-badge status-${device.activity_status}`}>
                        {device.presence_status === "active"
                          ? "LIVE"
                          : device.activity_status.replaceAll("_", " ")}
                      </span>
                    </button>
                  ))}
                </div>
              </WindowPanel>

              <div className="device-selected-detail" aria-live="polite">
                {!selectedId && (
                  <div className="device-state device-select-hint">
                    <span aria-hidden="true">✦</span>
                    <strong>Select a device to explore its profile</strong>
                    <p>NYX only lists identifiers and activity observed in capture data.</p>
                  </div>
                )}
                {detailLoading && <div className="device-state" role="status">Loading device history…</div>}
                {selectedDevice && !detailLoading && <DeviceDetail device={selectedDevice} />}
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}
