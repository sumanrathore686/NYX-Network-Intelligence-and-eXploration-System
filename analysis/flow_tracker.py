from datetime import datetime, timedelta


class FlowTracker:
    """Maintain bidirectional TCP/UDP flow lifecycles."""

    def __init__(self, timeout=60):
        self.flows = {}
        self.completed_flows = {}
        self.timeout = timeout
        self.flow_count = 0

    def create_flow_key(self, packet_data):
        protocol = packet_data.get("protocol")
        if protocol not in ("TCP", "UDP"):
            return None

        src_ip = packet_data.get("src_ip")
        dst_ip = packet_data.get("dst_ip")
        src_port = packet_data.get("src_port")
        dst_port = packet_data.get("dst_port")
        if None in (src_ip, dst_ip, src_port, dst_port):
            return None

        endpoints = tuple(sorted(((src_ip, int(src_port)), (dst_ip, int(dst_port)))))
        return protocol, endpoints

    def get_timestamp(self, packet_data):
        value = packet_data.get("timestamp")
        if isinstance(value, datetime):
            return value
        try:
            return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except (TypeError, ValueError):
            return datetime.now()

    def update_flow(self, packet_data, direction=None):
        flow_key = self.create_flow_key(packet_data)
        if flow_key is None:
            return None

        now = self.get_timestamp(packet_data)
        self.remove_expired_flows(now)

        if flow_key not in self.flows:
            self.flow_count += 1
            endpoints = flow_key[1]
            self.flows[flow_key] = {
                "flow_id": self.flow_count,
                "protocol": flow_key[0],
                "endpoint_1": endpoints[0],
                "endpoint_2": endpoints[1],
                "src_ip": packet_data["src_ip"],
                "dst_ip": packet_data["dst_ip"],
                "src_port": packet_data["src_port"],
                "dst_port": packet_data["dst_port"],
                "packets": 0,
                "bytes": 0,
                "payload_bytes": 0,
                "inbound_packets": 0,
                "outbound_packets": 0,
                "inbound_bytes": 0,
                "outbound_bytes": 0,
                "first_seen": now,
                "last_seen": now,
                "tcp_fin_seen": False,
                "tcp_rst_seen": False,
                "status": "active",
            }

        flow = self.flows[flow_key]
        size = int(packet_data.get("size") or 0)
        payload = int(packet_data.get("payload_length") or 0)
        flow["packets"] += 1
        flow["bytes"] += size
        flow["payload_bytes"] += payload
        flow["last_seen"] = max(flow["last_seen"], now)

        if direction == "Inbound":
            flow["inbound_packets"] += 1
            flow["inbound_bytes"] += size
        elif direction == "Outbound":
            flow["outbound_packets"] += 1
            flow["outbound_bytes"] += size

        flags = str(packet_data.get("tcp_flags", "")).upper()
        if "F" in flags:
            flow["tcp_fin_seen"] = True
        if "R" in flags:
            flow["tcp_rst_seen"] = True
        if flow["tcp_fin_seen"] or flow["tcp_rst_seen"]:
            flow["status"] = "completed"

        return flow

    def finalize_flow(self, flow_key, reason="completed"):
        flow = self.flows.pop(flow_key, None)
        if flow is None:
            return None
        completed = dict(flow)
        completed["status"] = reason
        completed["completed_at"] = completed["last_seen"]
        self.completed_flows[completed["flow_id"]] = completed
        return completed

    def remove_expired_flows(self, current_time):
        expired = []
        for key, flow in list(self.flows.items()):
            age = current_time - flow["last_seen"]
            if age >= timedelta(seconds=self.timeout):
                expired.append(key)
        for key in expired:
            self.finalize_flow(key, "expired")
        return len(expired)

    def finalize_all(self):
        for key in list(self.flows):
            self.finalize_flow(key, "capture-ended")

    def get_active_flows(self):
        return list(self.flows.values())

    def get_completed_flows(self):
        return list(self.completed_flows.values())
