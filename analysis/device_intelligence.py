import ipaddress
import json
import logging
import sqlite3
from contextlib import closing
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from statistics import mean, pstdev


LOGGER = logging.getLogger("nyx.device_intelligence")
MIN_BASELINE_SESSIONS = 3


def _as_datetime(value):
    if isinstance(value, datetime):
        return value
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None


def _as_mac(value):
    if not isinstance(value, str):
        return None
    mac = value.strip().lower().replace("-", ":")
    parts = mac.split(":")
    if len(parts) != 6:
        return None
    try:
        octets = [int(part, 16) for part in parts]
    except ValueError:
        return None
    if len(octets) != 6 or any(not 0 <= octet <= 255 for octet in octets):
        return None
    if all(octet == 0 for octet in octets) or all(octet == 255 for octet in octets):
        return None
    if octets[0] & 1:
        return None
    return ":".join(f"{octet:02x}" for octet in octets)


def _counter_dict(counter):
    return dict(sorted(counter.items()))


class DeviceIntelligenceTracker:
    """Aggregate observed local endpoint metadata for one capture."""

    def __init__(self, capture_id, local_networks):
        self.capture_id = capture_id
        self.local_networks = tuple(
            network if hasattr(network, "version") else ipaddress.ip_network(network)
            for network in local_networks
        )
        self.devices = {}
        self._dirty_device_ids = set()
        self.flow_to_devices = defaultdict(set)
        self.hostname_by_ip = defaultdict(set)

    def _is_local_ip(self, value):
        if not value:
            return False
        try:
            address = ipaddress.ip_address(str(value).split("%")[0])
        except ValueError:
            return False
        if address.is_multicast or address.is_unspecified:
            return False
        for network in self.local_networks:
            if network.version != address.version or address not in network:
                continue
            if address == network.network_address:
                return False
            if (
                isinstance(network, ipaddress.IPv4Network)
                and address == network.broadcast_address
            ):
                return False
            return True
        return False

    def _identity(self, address, mac):
        normalized_mac = _as_mac(mac)
        if normalized_mac:
            return f"mac:{normalized_mac}", normalized_mac
        if address:
            return f"ip:{address}@capture:{self.capture_id}", None
        return None, None

    @staticmethod
    def _flow_key(packet):
        protocol = str(packet.get("protocol") or "").upper()
        source_ip = packet.get("src_ip")
        destination_ip = packet.get("dst_ip")
        source_port = packet.get("src_port")
        destination_port = packet.get("dst_port")
        if (
            protocol not in {"TCP", "UDP"}
            or not source_ip
            or not destination_ip
            or source_port is None
            or destination_port is None
        ):
            return None
        endpoints = (
            (str(source_ip), int(source_port) if source_port is not None else None),
            (
                str(destination_ip),
                int(destination_port) if destination_port is not None else None,
            ),
        )
        return protocol, tuple(sorted(endpoints))

    def _new_device(self, device_id, address, mac, timestamp):
        identifier = (
            f"MAC observed · {mac}" if mac
            else f"IP observed · {address} (capture-scoped)"
        )
        return {
            "device_id": device_id,
            "identifier": identifier,
            "scope": "local_network_endpoint",
            "identification_status": "partially_identified",
            "ip_addresses": set(),
            "mac_addresses": set(),
            "first_seen": timestamp,
            "last_seen": timestamp,
            "packet_count": 0,
            "total_bytes": 0,
            "bytes_sent": 0,
            "bytes_received": 0,
            "observed_flow_keys": set(),
            "flow_statuses": {},
            "destinations": {},
            "protocol_distribution": Counter(),
            "service_distribution": Counter(),
            "communication_type_distribution": Counter(),
            "prediction_events": {},
            "alerts": [],
            "activity": {},
            "capture_id": self.capture_id,
        }

    def observe_packet(self, packet, service=None, alerts=None):
        source_ip = packet.get("src_ip")
        destination_ip = packet.get("dst_ip")
        protocol = str(packet.get("protocol") or "").upper()
        source_mac = _as_mac(packet.get("src_mac"))
        destination_mac = _as_mac(packet.get("dst_mac"))
        source_local = self._is_local_ip(source_ip) or (
            not source_ip and source_mac is not None
        )
        destination_local = self._is_local_ip(destination_ip) or (
            not destination_ip and destination_mac is not None
        )
        if protocol == "ARP" and packet.get("arp_operation") == 1:
            destination_local = False
        if not source_local and not destination_local:
            return []

        observed_at = _as_datetime(packet.get("timestamp"))
        timestamp = observed_at.isoformat() if observed_at else None
        size = max(0, int(packet.get("size") or 0))
        source_id = None
        destination_id = None
        endpoints = {}

        if source_local:
            source_id, source_mac = self._identity(source_ip, packet.get("src_mac"))
            if source_id:
                endpoints[source_id] = {
                    "ip": str(source_ip) if source_ip else None,
                    "mac": source_mac,
                    "sent": True,
                    "received": False,
                }
        if destination_local:
            destination_id, destination_mac = self._identity(
                destination_ip, packet.get("dst_mac")
            )
            if destination_id:
                existing = endpoints.get(destination_id)
                if existing:
                    existing["received"] = True
                else:
                    endpoints[destination_id] = {
                        "ip": str(destination_ip) if destination_ip else None,
                        "mac": destination_mac,
                        "sent": False,
                        "received": True,
                    }

        protocol = protocol or "UNKNOWN"
        service_name = (
            str(service.get("service") or "UNKNOWN")
            if isinstance(service, dict) else "UNKNOWN"
        )
        flow_key = self._flow_key(packet)
        bucket_time = (
            observed_at.replace(second=0, microsecond=0).isoformat()
            if observed_at else None
        )
        peer_ips = {
            device_id: (
                str(destination_ip) if device_id == source_id and destination_ip
                else str(source_ip) if device_id != source_id and source_ip
                else None
            )
            for device_id in endpoints
        }
        alert_rows = [dict(alert) for alert in (alerts or []) if isinstance(alert, dict)]

        for device_id, endpoint in endpoints.items():
            device = self.devices.setdefault(
                device_id,
                self._new_device(
                    device_id,
                    endpoint["ip"],
                    endpoint["mac"],
                    timestamp,
                ),
            )
            if endpoint["ip"]:
                device["ip_addresses"].add(endpoint["ip"])
            if endpoint["mac"]:
                device["mac_addresses"].add(endpoint["mac"])
                device["identifier"] = f"MAC observed · {endpoint['mac']}"
            if timestamp:
                device["first_seen"] = (
                    timestamp if device["first_seen"] is None
                    else min(device["first_seen"], timestamp)
                )
                device["last_seen"] = (
                    timestamp if device["last_seen"] is None
                    else max(device["last_seen"], timestamp)
                )
            device["packet_count"] += 1
            device["total_bytes"] += size
            if endpoint["sent"] and endpoint["received"]:
                pass
            elif endpoint["sent"]:
                device["bytes_sent"] += size
            elif endpoint["received"]:
                device["bytes_received"] += size
            device["protocol_distribution"][protocol] += 1
            device["service_distribution"][service_name] += 1
            if flow_key is not None:
                device["observed_flow_keys"].add(flow_key)
            peer_ip = peer_ips[device_id]
            if peer_ip and peer_ip != endpoint["ip"]:
                destination = device["destinations"].setdefault(
                    peer_ip,
                    {
                        "ip": peer_ip,
                        "hostname": None,
                        "packet_count": 0,
                        "bytes": 0,
                        "ports": set(),
                        "protocols": Counter(),
                        "services": Counter(),
                        "first_seen": timestamp,
                        "last_seen": timestamp,
                    },
                )
                destination["packet_count"] += 1
                destination["bytes"] += size
                if timestamp:
                    destination["first_seen"] = (
                        timestamp if destination["first_seen"] is None
                        else min(destination["first_seen"], timestamp)
                    )
                    destination["last_seen"] = (
                        timestamp if destination["last_seen"] is None
                        else max(destination["last_seen"], timestamp)
                    )
                destination["protocols"][protocol] += 1
                destination["services"][service_name] += 1
                for port in (packet.get("src_port"), packet.get("dst_port")):
                    if port is not None:
                        destination["ports"].add(int(port))

            if bucket_time:
                bucket = device["activity"].setdefault(
                    bucket_time,
                    {
                        "bucket_start": bucket_time,
                        "first_seen": timestamp,
                        "last_seen": timestamp,
                        "packet_count": 0,
                        "total_bytes": 0,
                        "bytes_sent": 0,
                        "bytes_received": 0,
                        "destinations": set(),
                        "protocol_distribution": Counter(),
                        "service_distribution": Counter(),
                        "alerts": [],
                        "prediction_events": [],
                    },
                )
                bucket["first_seen"] = (
                    timestamp if bucket["first_seen"] is None
                    else min(bucket["first_seen"], timestamp)
                )
                bucket["last_seen"] = (
                    timestamp if bucket["last_seen"] is None
                    else max(bucket["last_seen"], timestamp)
                )
                bucket["packet_count"] += 1
                bucket["total_bytes"] += size
                if endpoint["sent"] and not endpoint["received"]:
                    bucket["bytes_sent"] += size
                elif endpoint["received"] and not endpoint["sent"]:
                    bucket["bytes_received"] += size
                if peer_ip and peer_ip != endpoint["ip"]:
                    bucket["destinations"].add(peer_ip)
                bucket["protocol_distribution"][protocol] += 1
                bucket["service_distribution"][service_name] += 1
                if alert_rows:
                    device["alerts"].extend(alert_rows)
                    bucket["alerts"].extend(alert_rows)
            elif alert_rows:
                device["alerts"].extend(alert_rows)
            self._dirty_device_ids.add(device_id)

        if flow_key is not None:
            linked = {value for value in (source_id, destination_id) if value}
            self.flow_to_devices[flow_key].update(linked)
        self._record_dns(packet)
        return sorted(endpoints)

    def _record_dns(self, packet):
        query = packet.get("dns_query")
        if not query:
            return
        for answer in packet.get("dns_answers") or []:
            if not isinstance(answer, dict) or answer.get("type") not in {"A", "AAAA"}:
                continue
            address = answer.get("value")
            if address:
                self.hostname_by_ip[str(address)].add(str(query).rstrip("."))
                for device in self.devices.values():
                    destination = device["destinations"].get(str(address))
                    if destination:
                        destination["hostname"] = str(query).rstrip(".")
                        self._dirty_device_ids.add(device["device_id"])

    def record_flow(self, packet, flow):
        flow_key = self._flow_key(packet)
        if flow_key is None:
            return
        linked = self.flow_to_devices.get(flow_key, set())
        flow_id = flow.get("flow_id")
        status = "completed" if flow.get("status") == "completed" else "active"
        for device_id in linked:
            device = self.devices.get(device_id)
            if device is not None and flow_id is not None:
                device["flow_statuses"][str(flow_id)] = status
                self._dirty_device_ids.add(device_id)

    def set_flow_status(self, flow_id, status):
        for device_id in self.flow_to_devices.values():
            for linked_id in device_id:
                device = self.devices.get(linked_id)
                if device and str(flow_id) in device["flow_statuses"]:
                    device["flow_statuses"][str(flow_id)] = (
                        "active" if status == "active" else "completed"
                    )
                    self._dirty_device_ids.add(linked_id)

    def record_prediction(self, packet, flow_id, prediction):
        flow_key = self._flow_key(packet)
        if flow_key is None or not isinstance(prediction, dict):
            return
        label = prediction.get("predicted_communication_type")
        if not label:
            return
        for device_id in self.flow_to_devices.get(flow_key, set()):
            device = self.devices.get(device_id)
            if device is None:
                continue
            event = {
                "flow_id": flow_id,
                "predicted_communication_type": str(label),
                "confidence": prediction.get("confidence"),
                "confidence_category": prediction.get("confidence_category"),
                "insufficient_evidence": bool(
                    prediction.get("insufficient_evidence", False)
                ),
                "prediction_status": prediction.get("prediction_status", "success"),
                "timestamp": packet.get("timestamp"),
            }
            device["prediction_events"][str(flow_id)] = event
            device["communication_type_distribution"][str(label)] += 1
            self._dirty_device_ids.add(device_id)
            event_time = _as_datetime(event.get("timestamp"))
            if event_time:
                bucket_time = event_time.replace(
                    second=0, microsecond=0
                ).isoformat()
                bucket = device["activity"].get(bucket_time)
                if bucket is not None:
                    bucket["prediction_events"].append(event)

    def get_profiles(self, device_ids=None):
        profiles = []
        selected_ids = (
            set(self.devices) if device_ids is None else set(device_ids)
        )
        for device_id in selected_ids:
            device = self.devices.get(device_id)
            if device is None:
                continue
            destinations = []
            for row in device["destinations"].values():
                hostnames = self.hostname_by_ip.get(row["ip"], set())
                if hostnames:
                    row["hostname"] = sorted(hostnames)[0]
                destinations.append({
                    **row,
                    "ports": sorted(row["ports"]),
                    "protocols": _counter_dict(row["protocols"]),
                    "services": _counter_dict(row["services"]),
                })
            destinations.sort(
                key=lambda row: (-row["bytes"], row["ip"])
            )
            for destination in destinations:
                destination["scope"] = (
                    "local_network" if self._is_local_ip(destination["ip"])
                    else "outside_observed_local_network"
                )
            activity = []
            for row in device["activity"].values():
                activity.append({
                    **row,
                    "destinations": sorted(row["destinations"]),
                    "protocol_distribution": _counter_dict(
                        row["protocol_distribution"]
                    ),
                    "service_distribution": _counter_dict(
                        row["service_distribution"]
                    ),
                })
            activity.sort(key=lambda row: row["bucket_start"])
            first_seen = _as_datetime(device["first_seen"])
            last_seen = _as_datetime(device["last_seen"])
            duration = (
                (last_seen - first_seen).total_seconds()
                if first_seen is not None and last_seen is not None
                else 0
            )
            flow_statuses = list(device["flow_statuses"].values())
            profile = {
                key: value
                for key, value in device.items()
                if key not in {
                    "ip_addresses", "mac_addresses", "observed_flow_keys",
                    "flow_statuses", "destinations", "protocol_distribution",
                    "service_distribution", "communication_type_distribution",
                    "prediction_events", "activity",
                }
            }
            profile.update({
                "ip_addresses": sorted(device["ip_addresses"]),
                "mac_addresses": sorted(device["mac_addresses"]),
                "average_packet_size": (
                    device["total_bytes"] / device["packet_count"]
                    if device["packet_count"] else 0
                ),
                "observed_packet_rate_per_second": (
                    device["packet_count"] / duration if duration > 0 else None
                ),
                "observed_flow_count": len(device["observed_flow_keys"]),
                "active_flow_count": flow_statuses.count("active"),
                "completed_flow_count": flow_statuses.count("completed"),
                "destination_count": len(destinations),
                "destinations": destinations,
                "protocol_distribution": _counter_dict(
                    device["protocol_distribution"]
                ),
                "service_distribution": _counter_dict(
                    device["service_distribution"]
                ),
                "communication_type_distribution": _counter_dict(
                    device["communication_type_distribution"]
                ),
                "prediction_events": sorted(
                    device["prediction_events"].values(),
                    key=lambda row: row.get("timestamp") or "",
                ),
                "alerts": device["alerts"],
                "activity": activity,
            })
            profiles.append(profile)
        self._dirty_device_ids.difference_update(selected_ids)
        return sorted(profiles, key=lambda row: row["device_id"])

    def get_changed_profiles(self):
        return self.get_profiles(self._dirty_device_ids)


class DeviceIntelligenceService:
    """Read persisted capture profiles and explain measured activity changes."""

    def __init__(self, database_path=None):
        self.database_path = Path(database_path) if database_path else None

    def _read_profiles(self):
        path = self.database_path
        if path is None or not path.is_file():
            return []
        try:
            uri = f"{path.resolve().as_uri()}?mode=ro"
            with closing(sqlite3.connect(uri, uri=True)) as connection:
                connection.row_factory = sqlite3.Row
                tables = connection.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' "
                    "AND name='device_profiles'"
                ).fetchone()
                if not tables:
                    return []
                rows = connection.execute(
                    """SELECT profiles.capture_id, profiles.device_id,
                    profiles.profile_json, captures.start_time, captures.end_time
                    FROM device_profiles AS profiles
                    LEFT JOIN captures ON captures.capture_id=profiles.capture_id
                    ORDER BY profiles.capture_id"""
                ).fetchall()
            output = []
            for row in rows:
                try:
                    profile = json.loads(row["profile_json"])
                except (TypeError, json.JSONDecodeError):
                    LOGGER.warning(
                        "Ignoring malformed device profile for capture=%s",
                        row["capture_id"],
                    )
                    continue
                profile["capture_id"] = row["capture_id"]
                profile["_capture_order"] = (
                    row["end_time"] or row["start_time"] or ""
                )
                output.append(profile)
            return output
        except sqlite3.Error:
            LOGGER.exception("Could not read persisted device profiles")
            raise

    @staticmethod
    def _sum_distribution(profiles, field):
        totals = Counter()
        for profile in profiles:
            totals.update(profile.get(field) or {})
        return _counter_dict(totals)

    @staticmethod
    def _merge_destinations(profiles):
        destinations = {}
        for profile in profiles:
            for row in profile.get("destinations") or []:
                ip = row.get("ip")
                if not ip:
                    continue
                combined = destinations.setdefault(
                    ip,
                    {
                        "ip": ip,
                        "scope": row.get("scope"),
                        "hostname": None,
                        "packet_count": 0,
                        "bytes": 0,
                        "ports": set(),
                        "protocols": Counter(),
                        "services": Counter(),
                        "first_seen": None,
                        "last_seen": None,
                    },
                )
                combined["hostname"] = combined["hostname"] or row.get("hostname")
                combined["packet_count"] += int(row.get("packet_count") or 0)
                combined["bytes"] += int(row.get("bytes") or 0)
                combined["ports"].update(row.get("ports") or [])
                combined["protocols"].update(
                    row.get("protocols") or {}
                )
                combined["services"].update(row.get("services") or {})
                first_seen = row.get("first_seen")
                last_seen = row.get("last_seen")
                if first_seen and (
                    combined["first_seen"] is None
                    or first_seen < combined["first_seen"]
                ):
                    combined["first_seen"] = first_seen
                if last_seen and (
                    combined["last_seen"] is None
                    or last_seen > combined["last_seen"]
                ):
                    combined["last_seen"] = last_seen
        result = []
        for row in destinations.values():
            row["ports"] = sorted(row["ports"])
            row["protocols"] = _counter_dict(row["protocols"])
            row["services"] = _counter_dict(row["services"])
            result.append(row)
        return sorted(result, key=lambda row: (-row["bytes"], row["ip"]))

    @staticmethod
    def _baseline(session_profiles):
        if not session_profiles:
            return {
                "status": "insufficient_history",
                "sample_count": 0,
                "minimum_samples": MIN_BASELINE_SESSIONS,
                "average_packets_per_capture": None,
                "average_bytes_per_capture": None,
                "average_destinations_per_capture": None,
                "average_packet_rate_per_second": None,
            }
        packets = [int(row.get("packet_count") or 0) for row in session_profiles]
        bytes_seen = [int(row.get("total_bytes") or 0) for row in session_profiles]
        destinations = [
            int(row.get("destination_count") or 0) for row in session_profiles
        ]
        rates = [
            row.get("observed_packet_rate_per_second")
            for row in session_profiles
            if isinstance(row.get("observed_packet_rate_per_second"), (int, float))
        ]
        sufficient = len(session_profiles) >= MIN_BASELINE_SESSIONS
        return {
            "status": "available" if sufficient else "insufficient_history",
            "sample_count": len(session_profiles),
            "minimum_samples": MIN_BASELINE_SESSIONS,
            "average_packets_per_capture": mean(packets),
            "average_bytes_per_capture": mean(bytes_seen),
            "average_destinations_per_capture": mean(destinations),
            "average_packet_rate_per_second": mean(rates) if rates else None,
        }

    @staticmethod
    def _insights(current, previous_profiles, baseline):
        device_id = current["device_id"]
        when = current.get("last_seen")
        insights = []
        if baseline["status"] != "available":
            insights.append({
                "device_id": device_id,
                "status": "insufficient_history",
                "what_changed": "A reliable historical baseline is not available yet.",
                "observed": (
                    f"{baseline['sample_count']} prior capture session(s); "
                    f"{MIN_BASELINE_SESSIONS} are required."
                ),
                "why_flagged": "There are too few prior observations for comparison.",
                "occurred_at": when,
                "severity": "info",
                "confidence": "limited",
                "limitations": ["This is an observation, not a security finding."],
            })
        else:
            packet_samples = [
                int(row.get("packet_count") or 0) for row in previous_profiles
            ]
            byte_samples = [
                int(row.get("total_bytes") or 0) for row in previous_profiles
            ]
            packet_mean = mean(packet_samples)
            packet_limit = max(
                packet_mean * 3,
                packet_mean + 3 * pstdev(packet_samples),
                20,
            )
            byte_mean = mean(byte_samples)
            byte_limit = max(
                byte_mean * 3,
                byte_mean + 3 * pstdev(byte_samples),
                65536,
            )
            current_packets = int(current.get("packet_count") or 0)
            current_bytes = int(current.get("total_bytes") or 0)
            baseline_destinations = {
                row.get("ip")
                for profile in previous_profiles
                for row in profile.get("destinations") or []
                if row.get("ip")
            }
            current_destinations = {
                row.get("ip")
                for row in current.get("destinations") or []
                if row.get("ip")
            }
            new_destinations = sorted(current_destinations - baseline_destinations)

            if current_packets > packet_limit or current_bytes > byte_limit:
                insights.append({
                    "device_id": device_id,
                    "status": "unusual_activity",
                    "what_changed": "Traffic volume was substantially higher than the recorded baseline.",
                    "observed": (
                        f"{current_packets} packets and {current_bytes} bytes in this capture; "
                        f"historical averages are {packet_mean:.1f} packets and "
                        f"{byte_mean:.0f} bytes."
                    ),
                    "why_flagged": (
                        "The current capture exceeds the baseline by a conservative "
                        "three-times threshold."
                    ),
                    "occurred_at": when,
                    "severity": "notice",
                    "confidence": "moderate",
                    "limitations": [
                        "A traffic change does not establish malicious activity.",
                        "Capture duration and network conditions can affect comparisons.",
                    ],
                })
            elif new_destinations:
                insights.append({
                    "device_id": device_id,
                    "status": "changed_activity",
                    "what_changed": (
                        f"{len(new_destinations)} destinations were not present in the "
                        "recorded baseline."
                    ),
                    "observed": ", ".join(new_destinations[:10]),
                    "why_flagged": (
                        "This destination set differs from earlier recorded sessions; "
                        "a new destination alone is not a security finding."
                    ),
                    "occurred_at": when,
                    "severity": "info",
                    "confidence": "limited",
                    "limitations": [
                        "A new destination is not evidence that it is malicious."
                    ],
                })
            else:
                insights.append({
                    "device_id": device_id,
                    "status": "normal",
                    "what_changed": "No substantial deviation from the recorded baseline was measured.",
                    "observed": (
                        f"{current_packets} packets and {current_bytes} bytes in this capture."
                    ),
                    "why_flagged": "Measured activity did not cross the configured change thresholds.",
                    "occurred_at": when,
                    "severity": "info",
                    "confidence": "moderate",
                    "limitations": [
                        "A normal comparison does not guarantee that all network activity is benign."
                    ],
                })

        for alert in current.get("alerts") or []:
            insights.append({
                "device_id": device_id,
                "status": "observed_alert",
                "what_changed": str(alert.get("description") or alert.get("type") or "An alert was recorded."),
                "observed": str(alert.get("type") or "Existing NYX alert"),
                "why_flagged": "This insight is based on an alert recorded by the existing NYX analyzer.",
                "occurred_at": alert.get("timestamp"),
                "severity": str(alert.get("severity") or "info").lower(),
                "confidence": "evidence-limited",
                "limitations": ["An alert is an observation, not proof of compromise."],
            })
        return insights

    def get_inventory(self, live_profiles=None, capture_active=False):
        persisted = self._read_profiles()
        live = [dict(row) for row in (live_profiles or [])]
        grouped = defaultdict(list)
        for row in persisted:
            grouped[row.get("device_id")].append(row)
        for row in live:
            row["_is_live"] = True
            grouped[row.get("device_id")].append(row)

        devices = []
        for device_id, sessions in grouped.items():
            if not device_id:
                continue
            sessions.sort(
                key=lambda row: (
                    bool(row.get("_is_live")),
                    row.get("_capture_order", ""),
                    row.get("last_seen") or "",
                )
            )
            latest = sessions[-1]
            baseline_sessions = sessions[:-1]
            baseline = self._baseline(baseline_sessions)
            merged = dict(latest)
            merged.pop("_capture_order", None)
            merged.pop("_is_live", None)
            merged["capture_count"] = len(sessions)
            merged["packet_count"] = sum(
                int(row.get("packet_count") or 0) for row in sessions
            )
            merged["total_bytes"] = sum(
                int(row.get("total_bytes") or 0) for row in sessions
            )
            merged["bytes_sent"] = sum(
                int(row.get("bytes_sent") or 0) for row in sessions
            )
            merged["bytes_received"] = sum(
                int(row.get("bytes_received") or 0) for row in sessions
            )
            merged["ip_addresses"] = sorted({
                address for row in sessions
                for address in row.get("ip_addresses") or []
            })
            merged["mac_addresses"] = sorted({
                address for row in sessions
                for address in row.get("mac_addresses") or []
            })
            merged["first_seen"] = min(
                (row["first_seen"] for row in sessions if row.get("first_seen")),
                default=None,
            )
            merged["last_seen"] = max(
                (row["last_seen"] for row in sessions if row.get("last_seen")),
                default=None,
            )
            merged["destinations"] = self._merge_destinations(sessions)
            merged["destination_count"] = len(merged["destinations"])
            merged["observed_flow_count"] = sum(
                int(row.get("observed_flow_count") or 0) for row in sessions
            )
            merged["active_flow_count"] = sum(
                int(row.get("active_flow_count") or 0) for row in sessions
            )
            merged["completed_flow_count"] = sum(
                int(row.get("completed_flow_count") or 0) for row in sessions
            )
            merged["protocol_distribution"] = self._sum_distribution(
                sessions, "protocol_distribution"
            )
            merged["service_distribution"] = self._sum_distribution(
                sessions, "service_distribution"
            )
            merged["communication_type_distribution"] = self._sum_distribution(
                sessions, "communication_type_distribution"
            )
            merged["prediction_events"] = [
                event
                for row in sessions
                for event in row.get("prediction_events") or []
            ]
            merged["alerts"] = [
                alert for row in sessions for alert in row.get("alerts") or []
            ]
            merged["activity"] = sorted(
                [
                    dict(activity, capture_id=row.get("capture_id"))
                    for row in sessions
                    for activity in row.get("activity") or []
                ],
                key=lambda row: row.get("first_seen") or "",
            )
            merged["average_packet_size"] = (
                merged["total_bytes"] / merged["packet_count"]
                if merged["packet_count"] else 0
            )
            merged["baseline"] = baseline
            merged["insights"] = self._insights(latest, baseline_sessions, baseline)
            merged["activity_status"] = merged["insights"][0]["status"]
            merged["presence_status"] = (
                "active" if capture_active and latest.get("_is_live")
                else "not_observed_live"
            )
            devices.append(merged)

        devices.sort(
            key=lambda row: (-row["total_bytes"], row["device_id"])
        )
        active = [row for row in devices if row["presence_status"] == "active"]
        changed = [
            row for row in devices if row["activity_status"] == "changed_activity"
        ]
        unusual = [
            row for row in devices if row["activity_status"] == "unusual_activity"
        ]
        summary = {
            "total_observed_devices": len(devices),
            "currently_active_devices": len(active),
            "changed_activity_devices": len(changed),
            "unusual_activity_devices": len(unusual),
            "total_device_bytes": sum(row["total_bytes"] for row in devices),
            "most_active_device": (
                {
                    "device_id": devices[0]["device_id"],
                    "identifier": devices[0]["identifier"],
                    "total_bytes": devices[0]["total_bytes"],
                }
                if devices else None
            ),
            "recently_discovered_devices": [
                {
                    "device_id": row["device_id"],
                    "identifier": row["identifier"],
                    "first_seen": row["first_seen"],
                }
                for row in sorted(
                    devices,
                    key=lambda row: row.get("first_seen") or "",
                    reverse=True,
                )[:5]
            ],
            "traffic_total_note": (
                "Device totals are endpoint observations; traffic between two "
                "observed local devices may be counted for both endpoints."
            ),
        }
        return {"devices": devices, "summary": summary}

    def get_device(self, device_id, live_profiles=None, capture_active=False):
        inventory = self.get_inventory(live_profiles, capture_active)
        return next(
            (row for row in inventory["devices"] if row["device_id"] == device_id),
            None,
        )
