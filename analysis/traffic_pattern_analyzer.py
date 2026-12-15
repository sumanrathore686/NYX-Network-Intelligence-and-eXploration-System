
from collections import defaultdict, deque
from datetime import datetime
from statistics import mean, pstdev
from math import log2


class TrafficPatternAnalyzer:

    def __init__(
        self,
        large_transfer_threshold=5 * 1024 * 1024,
        flow_timeout=60,
        window_seconds=60
    ):

        self.large_transfer_threshold = large_transfer_threshold
        self.flow_timeout = flow_timeout
        self.window_seconds = window_seconds

        # Track active flows
        self.flows = {}

        # Track when flows first appeared
        self.flow_start_times = {}

        # Track recent connection times per destination
        self.connection_history = defaultdict(deque)

        # Track packet sizes per destination
        self.packet_size_history = defaultdict(deque)

        # Track DNS queries
        self.dns_history = defaultdict(deque)

        # Track alerts already generated
        self.alerted_flows = set()
        self.alerted_destinations = set()
        self.alerted_domains = set()
        self._current_timestamp = None
        self.alert_cooldowns = {}
        self.alert_cooldown_seconds = 30

    # --------------------------------------------------
    # TIME HANDLING
    # --------------------------------------------------

    def get_timestamp(self, packet_data):

        timestamp = packet_data.get("timestamp")

        if isinstance(timestamp, datetime):
            return timestamp.timestamp()

        if isinstance(timestamp, str):
            return datetime.fromisoformat(timestamp).timestamp()

        return datetime.now().timestamp()

    # --------------------------------------------------
    # FLOW IDENTIFICATION
    # --------------------------------------------------

    def get_flow_key(self, packet_data):

        src_ip = packet_data.get("src_ip")
        dst_ip = packet_data.get("dst_ip")
        src_port = packet_data.get("src_port")
        dst_port = packet_data.get("dst_port")
        protocol = packet_data.get("protocol")

        if None in (src_ip, dst_ip, src_port, dst_port, protocol):
            return None

        endpoint1 = (src_ip, src_port)
        endpoint2 = (dst_ip, dst_port)

        # Sort endpoints to identify both directions
        # as the same flow.
        endpoints = tuple(sorted((endpoint1, endpoint2)))

        return (protocol, endpoints)

    # --------------------------------------------------
    # ALERT CREATION
    # --------------------------------------------------

    def create_alert(
        self,
        alert_type,
        severity,
        description,
        evidence,
        timestamp=None,
    ):
        alert_timestamp = (
            datetime.fromtimestamp(timestamp).isoformat()
            if isinstance(timestamp, (int, float))
            else (
                datetime.fromtimestamp(self._current_timestamp).isoformat()
                if self._current_timestamp is not None
                else datetime.now().isoformat()
            )
        )
        cooldown_key = (alert_type, str(evidence))
        now = self._current_timestamp or datetime.now().timestamp()
        previous = self.alert_cooldowns.get(cooldown_key)
        if previous is not None and now - previous < self.alert_cooldown_seconds:
            return None
        self.alert_cooldowns[cooldown_key] = now
        return {
            "type": alert_type,
            "severity": severity,
            "description": description,
            "evidence": evidence,
            "timestamp": alert_timestamp
        }

    # --------------------------------------------------
    # PERIODIC COMMUNICATION DETECTION
    # --------------------------------------------------

    def detect_periodic_communication(
        self,
        destination,
        timestamp
    ):

        history = self.connection_history[destination]

        history.append(timestamp)

        # Keep only recent observations
        while history and timestamp - history[0] > 600:
            history.popleft()

        # Need at least 6 connection observations
        if len(history) < 6:
            return None

        intervals = [
            history[i] - history[i - 1]
            for i in range(1, len(history))
        ]

        average_interval = mean(intervals)

        if average_interval <= 0:
            return None

        deviation = pstdev(intervals)

        variation = deviation / average_interval

        # Low variation means connections occur
        # at relatively regular intervals.
        if variation <= 0.20:

            if destination not in self.alerted_destinations:

                self.alerted_destinations.add(destination)

                return self.create_alert(
                    "PERIODIC_COMMUNICATION",
                    "MEDIUM",
                    "Repeated connections at relatively regular intervals.",
                    {
                        "destination": destination,
                        "observations": len(history),
                        "average_interval_seconds": round(
                            average_interval, 2
                        ),
                        "interval_variation": round(variation, 3)
                    }
                )

        return None

    # --------------------------------------------------
    # LARGE OUTBOUND TRANSFER DETECTION
    # --------------------------------------------------

    def detect_large_transfer(
        self,
        flow_key,
        packet_size,
        direction
    ):

        if direction != "Outbound":
            return None

        flow = self.flows[flow_key]

        flow["outbound_bytes"] += packet_size

        if (
            flow["outbound_bytes"] >= self.large_transfer_threshold
            and flow_key not in self.alerted_flows
        ):

            self.alerted_flows.add(flow_key)

            return self.create_alert(
                "LARGE_OUTBOUND_TRANSFER",
                "MEDIUM",
                "A flow has transferred a large amount of outbound data.",
                {
                    "destination": flow["destination"],
                    "protocol": flow["protocol"],
                    "outbound_bytes": flow["outbound_bytes"]
                }
            )

        return None

    # --------------------------------------------------
    # PACKET SIZE BURST DETECTION
    # --------------------------------------------------

    def detect_packet_size_burst(
        self,
        destination,
        packet_size,
        timestamp
    ):

        history = self.packet_size_history[destination]

        history.append((timestamp, packet_size))

        while history and timestamp - history[0][0] > 10:
            history.popleft()

        # Detect repeated large packets within 10 seconds.
        large_packets = [
            size for _, size in history if size >= 1300
        ]

        if len(large_packets) >= 20:

            average_size = mean(large_packets)

            return self.create_alert(
                "LARGE_PACKET_BURST",
                "LOW",
                "Repeated large packets observed in a short period.",
                {
                    "destination": destination,
                    "large_packet_count": len(large_packets),
                    "average_packet_size": round(average_size, 2),
                    "observation_window_seconds": 10
                }
            )

        return None

    # --------------------------------------------------
    # CONNECTION FREQUENCY DETECTION
    # --------------------------------------------------

    def detect_connection_frequency(
        self,
        destination,
        timestamp
    ):

        history = self.connection_history[destination]

        # Remove observations older than 60 seconds
        while history and timestamp - history[0] > self.window_seconds:
            history.popleft()

        if len(history) >= 30:

            return self.create_alert(
                "HIGH_CONNECTION_FREQUENCY",
                "MEDIUM",
                "A destination received many new flow connections in a short period.",
                {
                    "destination": destination,
                    "connections_in_window": len(history),
                    "window_seconds": self.window_seconds
                }
            )

        return None

    # --------------------------------------------------
    # UNUSUAL DESTINATION PORT DETECTION
    # --------------------------------------------------

    def detect_unusual_port(self, packet_data, direction):

        if direction != "Outbound":
            return None

        protocol = packet_data.get("protocol")
        destination_port = packet_data.get("dst_port")

        if destination_port is None:
            return None

        common_ports = {
            "TCP": {
                20, 21, 22, 23, 25, 53, 80, 110,
                143, 443, 445, 465, 587, 993, 995,
                3306, 3389, 5432, 8080, 8443
            },
            "UDP": {
                53, 67, 68, 123, 137, 138, 443,
                500, 1900, 5353
            }
        }

        if destination_port not in common_ports.get(protocol, set()):

            return self.create_alert(
                "UNCOMMON_DESTINATION_PORT",
                "LOW",
                "Outbound traffic uses a port outside NYX's common-port list.",
                {
                    "destination": packet_data.get("dst_ip"),
                    "protocol": protocol,
                    "destination_port": destination_port
                }
            )

        return None

    # --------------------------------------------------
    # DNS DOMAIN ANALYSIS
    # --------------------------------------------------

    def calculate_entropy(self, text):

        if not text:
            return 0

        frequencies = {}

        for character in text:
            frequencies[character] = frequencies.get(character, 0) + 1

        entropy = 0

        for count in frequencies.values():

            probability = count / len(text)

            entropy -= probability * log2(probability)

        return entropy

    def detect_dns_patterns(self, packet_data, timestamp):

        alerts = []

        domain = packet_data.get("dns_query")

        if not domain:
            return alerts

        domain = domain.lower().rstrip(".")

        history = self.dns_history[domain]

        history.append(timestamp)

        while history and timestamp - history[0] > self.window_seconds:
            history.popleft()

        # Detect frequent queries for one domain
        if len(history) >= 30 and domain not in self.alerted_domains:

            self.alerted_domains.add(domain)

            alerts.append(
                self.create_alert(
                    "HIGH_DNS_QUERY_FREQUENCY",
                    "MEDIUM",
                    "The same domain was queried repeatedly in a short period.",
                    {
                        "domain": domain,
                        "query_count": len(history),
                        "window_seconds": self.window_seconds
                    }
                )
            )

        # Check unusually long domain names
        if len(domain) >= 50:

            alerts.append(
                self.create_alert(
                    "LONG_DNS_DOMAIN",
                    "LOW",
                    "An unusually long DNS domain name was observed.",
                    {
                        "domain": domain,
                        "domain_length": len(domain)
                    }
                )
            )

        # Check long individual labels for high entropy
        labels = domain.split(".")

        for label in labels:

            if len(label) >= 20:

                entropy = self.calculate_entropy(label)

                if entropy >= 3.5:

                    alerts.append(
                        self.create_alert(
                            "HIGH_ENTROPY_DNS_LABEL",
                            "MEDIUM",
                            "A long DNS label has relatively high character entropy.",
                            {
                                "domain": domain,
                                "label": label,
                                "entropy": round(entropy, 3)
                            }
                        )
                    )

                    break

        return alerts

    # --------------------------------------------------
    # FLOW DURATION AND VOLUME ANALYSIS
    # --------------------------------------------------

    def detect_flow_characteristics(
        self,
        flow_key,
        timestamp
    ):

        flow = self.flows[flow_key]

        duration = timestamp - flow["start_time"]

        alerts = []

        # Long-running flow
        if duration >= 600 and "long" not in flow["flags"]:

            flow["flags"].add("long")

            alerts.append(
                self.create_alert(
                    "LONG_DURATION_FLOW",
                    "LOW",
                    "A network flow has remained active for at least 10 minutes.",
                    {
                        "destination": flow["destination"],
                        "duration_seconds": round(duration, 2),
                        "protocol": flow["protocol"]
                    }
                )
            )

        # High total volume
        if (
            flow["total_bytes"] >= 10 * 1024 * 1024
            and "volume" not in flow["flags"]
        ):

            flow["flags"].add("volume")

            alerts.append(
                self.create_alert(
                    "HIGH_VOLUME_FLOW",
                    "MEDIUM",
                    "A network flow has transferred more than 10 MB.",
                    {
                        "destination": flow["destination"],
                        "total_bytes": flow["total_bytes"],
                        "duration_seconds": round(duration, 2)
                    }
                )
            )

        return alerts

    # --------------------------------------------------
    # MAIN ANALYSIS FUNCTION
    # --------------------------------------------------

    def analyze(self, packet_data, direction):

        alerts = []

        timestamp = self.get_timestamp(packet_data)
        self._current_timestamp = timestamp

        packet_size = packet_data.get("size", 0)

        flow_key = self.get_flow_key(packet_data)

        # DNS analysis does not require a normal TCP/UDP flow.
        if packet_data.get("is_dns"):

            alerts.extend(
                self.detect_dns_patterns(packet_data, timestamp)
            )

        if flow_key is None:
            return alerts

        src_ip = packet_data.get("src_ip")
        dst_ip = packet_data.get("dst_ip")

        if direction == "Outbound":
            destination = dst_ip

        elif direction == "Inbound":
            destination = src_ip

        else:
            destination = dst_ip

        # Determine whether this is a new flow.
        is_new_flow = flow_key not in self.flows

        # Create flow state
        if is_new_flow:

            self.flows[flow_key] = {
                "start_time": timestamp,
                "last_seen": timestamp,
                "total_bytes": 0,
                "outbound_bytes": 0,
                "destination": destination,
                "protocol": packet_data.get("protocol"),
                "flags": set()
            }

            self.flow_start_times[flow_key] = timestamp

        flow = self.flows[flow_key]

        # Update flow statistics
        flow["last_seen"] = timestamp
        flow["total_bytes"] += packet_size

        # New flow observations are used for connection analysis.
        if is_new_flow:

            self.connection_history[destination].append(timestamp)

            alert = self.detect_periodic_communication(
                destination, timestamp
            )

            if alert:
                alerts.append(alert)

            alert = self.detect_connection_frequency(
                destination, timestamp
            )

            if alert:
                alerts.append(alert)

        # Analyze outbound volume
        alert = self.detect_large_transfer(
            flow_key, packet_size, direction
        )

        if alert:
            alerts.append(alert)

        # Analyze packet sizes
        alert = self.detect_packet_size_burst(
            destination, packet_size, timestamp
        )

        if alert:
            alerts.append(alert)

        # Analyze destination port
        alert = self.detect_unusual_port(
            packet_data, direction
        )

        if alert:
            alerts.append(alert)

        # Analyze duration and total flow volume
        alerts.extend(
            self.detect_flow_characteristics(
                flow_key, timestamp
            )
        )

        return alerts

    # --------------------------------------------------
    # EXPIRED FLOW CLEANUP
    # --------------------------------------------------

    def cleanup(self, current_time=None):

        if current_time is None:
            current_time = datetime.now().timestamp()

        expired_flows = []

        for flow_key, flow in self.flows.items():

            if current_time - flow["last_seen"] > self.flow_timeout:
                expired_flows.append(flow_key)

        for flow_key in expired_flows:

            del self.flows[flow_key]
            self.flow_start_times.pop(flow_key, None)
            self.alerted_flows.discard(flow_key)

        return len(expired_flows)
