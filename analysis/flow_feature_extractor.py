
from collections import deque
from datetime import datetime
from math import sqrt


class FlowFeatureExtractor:

    def __init__(self, activity_timeout_microseconds=5_000_000):

        # Stores feature information separately for every flow
        self.flow_features = {}

        # How many recent packet observations to preserve
        self.sequence_limit = 20
        self.activity_timeout_microseconds = activity_timeout_microseconds

    def get_timestamp(self, value):

        if isinstance(value, datetime):
            return value

        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))

    def create_flow_record(self, timestamp, packet_size):

        return {
            "packet_count": 0,
            "total_bytes": 0,
            "total_payload_bytes": 0,

            "min_packet_size": packet_size,
            "max_packet_size": packet_size,
            "sum_packet_sizes": 0,
            "sum_packet_sizes_squared": 0,

            "inbound_packets": 0,
            "outbound_packets": 0,
            "other_packets": 0,

            "inbound_bytes": 0,
            "outbound_bytes": 0,
            "other_bytes": 0,

            "first_seen": timestamp,
            "last_seen": timestamp,
            "active_observation_microseconds": 0.0,
            "previous_timestamp": None,
            "iscx_last_seen": timestamp,
            "training_timing_valid": timestamp is not None,
            "flowiat_values": [],
            "active_start_timestamp": timestamp,
            "active_end_timestamp": timestamp,
            "active_values": [],
            "idle_values": [],

            "interarrival_count": 0,
            "interarrival_sum": 0,
            "interarrival_sum_squared": 0,
            "min_interarrival": None,
            "max_interarrival": None,

            # Recent packet sequence
            "packet_size_sequence": deque(
                maxlen=self.sequence_limit
            ),

            "direction_sequence": deque(
                maxlen=self.sequence_limit
            ),

            # Events from the most recent 5 seconds
            "recent_events": deque()
        }

    def update(self, flow, packet_data, direction):

        if flow is None:
            return None

        flow_id = flow["flow_id"]

        try:
            timestamp = self.get_timestamp(packet_data.get("timestamp"))
        except (TypeError, ValueError):
            timestamp = None

        packet_size = packet_data.get("size") or 0
        payload_size = packet_data.get("payload_length") or 0

        # Create a record when this flow is first observed
        if flow_id not in self.flow_features:

            self.flow_features[flow_id] = (
                self.create_flow_record(timestamp, packet_size)
            )

        record = self.flow_features[flow_id]
        record["protocol"] = flow.get("protocol")
        record["source_ip"] = flow.get("src_ip")
        record["source_port"] = flow.get("src_port")
        record["destination_ip"] = flow.get("dst_ip")
        record["destination_port"] = flow.get("dst_port")

        # ----------------------------------
        # 1. Packet and byte statistics
        # ----------------------------------

        record["packet_count"] += 1
        record["total_bytes"] += packet_size
        record["total_payload_bytes"] += payload_size

        record["sum_packet_sizes"] += packet_size
        record["sum_packet_sizes_squared"] += packet_size ** 2

        record["min_packet_size"] = min(
            record["min_packet_size"], packet_size
        )

        record["max_packet_size"] = max(
            record["max_packet_size"], packet_size
        )

        # ----------------------------------
        # 2. Traffic direction statistics
        # ----------------------------------

        if direction == "Inbound":

            record["inbound_packets"] += 1
            record["inbound_bytes"] += packet_size

        elif direction == "Outbound":

            record["outbound_packets"] += 1
            record["outbound_bytes"] += packet_size

        else:

            record["other_packets"] += 1
            record["other_bytes"] += packet_size

        # ----------------------------------
        # 3. Inter-arrival time
        # ----------------------------------

        previous = record["previous_timestamp"]

        if timestamp is None:
            record["training_timing_valid"] = False
            record["previous_timestamp"] = None
        else:
            if record["first_seen"] is None:
                record["training_timing_valid"] = False

            if previous is not None:
                elapsed_seconds = (timestamp - previous).total_seconds()
                gap = max(0.0, elapsed_seconds)

                record["interarrival_count"] += 1
                record["interarrival_sum"] += gap
                record["interarrival_sum_squared"] += gap ** 2

                if record["min_interarrival"] is None:
                    record["min_interarrival"] = gap
                    record["max_interarrival"] = gap
                else:
                    record["min_interarrival"] = min(
                        record["min_interarrival"], gap
                    )
                    record["max_interarrival"] = max(
                        record["max_interarrival"], gap
                    )

                if elapsed_seconds < 0:
                    record["training_timing_valid"] = False
                else:
                    gap_microseconds = elapsed_seconds * 1_000_000
                    record["flowiat_values"].append(gap_microseconds)

                    active_end = record["active_end_timestamp"]
                    active_start = record["active_start_timestamp"]
                    if active_end is not None and active_start is not None:
                        activity_gap = (
                            timestamp - active_end
                        ).total_seconds() * 1_000_000
                        if activity_gap > self.activity_timeout_microseconds:
                            active_duration = (
                                active_end - active_start
                            ).total_seconds() * 1_000_000
                            if active_duration > 0:
                                record["active_observation_microseconds"] += active_duration
                                record["active_values"].append(active_duration)
                            record["idle_values"].append(activity_gap)
                            record["active_start_timestamp"] = timestamp
                            record["active_end_timestamp"] = timestamp
                        else:
                            record["active_end_timestamp"] = timestamp

            record["previous_timestamp"] = timestamp
            record["iscx_last_seen"] = timestamp
            if record["last_seen"] is None:
                record["last_seen"] = timestamp
            else:
                record["last_seen"] = max(record["last_seen"], timestamp)

        # ----------------------------------
        # 4. Recent packet sequences
        # ----------------------------------

        record["packet_size_sequence"].append(packet_size)
        record["direction_sequence"].append(direction)

        # ----------------------------------
        # 5. Recent traffic activity
        # ----------------------------------

        if timestamp is not None:
            record["recent_events"].append((timestamp, packet_size))

        # Keep only events from the last 5 seconds
        while timestamp is not None and record["recent_events"]:

            age = (
                timestamp - record["recent_events"][0][0]
            ).total_seconds()

            if age > 5:
                record["recent_events"].popleft()
            else:
                break

        # ----------------------------------
        # 6. Calculate derived features
        # ----------------------------------

        return self.get_features(flow_id)

    def get_features(self, flow_id):

        record = self.flow_features.get(flow_id)

        if record is None:
            return None

        count = record["packet_count"]
        if record["first_seen"] is not None and record["last_seen"] is not None:
            duration = max(
                0.0,
                (record["last_seen"] - record["first_seen"]).total_seconds()
            )
            current_active_duration = max(
                0.0,
                (
                    record["active_end_timestamp"]
                    - record["active_start_timestamp"]
                ).total_seconds(),
            )
        else:
            duration = 0.0
            current_active_duration = 0.0

        average_size = record["sum_packet_sizes"] / count

        variance = (
            record["sum_packet_sizes_squared"] / count
        ) - (average_size ** 2)

        std_packet_size = sqrt(max(0.0, variance))

        # Avoid division by zero for a one-packet flow
        if duration > 0:

            packets_per_second = count / duration
            bytes_per_second = record["total_bytes"] / duration

        else:

            packets_per_second = 0.0
            bytes_per_second = 0.0

        # Inter-arrival statistics
        iat_count = record["interarrival_count"]

        if iat_count > 0:

            average_interarrival = (
                record["interarrival_sum"] / iat_count
            )

            iat_variance = (
                record["interarrival_sum_squared"] / iat_count
            ) - (average_interarrival ** 2)

            std_interarrival = sqrt(max(0.0, iat_variance))

        else:

            average_interarrival = 0.0
            std_interarrival = 0.0

        inbound_bytes = record["inbound_bytes"]
        outbound_bytes = record["outbound_bytes"]
        directional_total = inbound_bytes + outbound_bytes
        directional_byte_ratio = (
            outbound_bytes / inbound_bytes if inbound_bytes > 0 else
            (float("inf") if outbound_bytes > 0 else 0.0)
        )
        bidirectional_ratio = (
            min(inbound_bytes, outbound_bytes) / max(inbound_bytes, outbound_bytes)
            if directional_total > 0 and max(inbound_bytes, outbound_bytes) > 0
            else 0.0
        )
        direction_sequence = list(record["direction_sequence"])
        direction_changes = sum(
            1 for previous, current in zip(direction_sequence, direction_sequence[1:])
            if previous != current
        )
        interarrival_values = []
        idle_periods = 0
        burst_count = 0
        if iat_count > 0:
            for event_index, (event_time, _) in enumerate(record["recent_events"]):
                if event_index > 0:
                    gap = (event_time - record["recent_events"][event_index - 1][0]).total_seconds()
                    interarrival_values.append(gap)
                    idle_periods += gap >= 5
            burst_count = sum(1 for gap in interarrival_values if gap <= 0.05)

        packet_distribution = {}
        for size in record["packet_size_sequence"]:
            bucket = f"{(size // 100) * 100}-{(size // 100) * 100 + 99}"
            packet_distribution[bucket] = packet_distribution.get(bucket, 0) + 1

        periodicity = (
            1.0 - (std_interarrival / average_interarrival)
            if average_interarrival > 0 and iat_count >= 2
            else 0.0
        )

        # Recent activity within the last 1 and 5 seconds
        now = record["last_seen"]

        packets_last_1s = 0
        bytes_last_1s = 0
        packets_last_5s = 0
        bytes_last_5s = 0

        for event_time, size in record["recent_events"]:

            age = (now - event_time).total_seconds()

            if age <= 5:

                packets_last_5s += 1
                bytes_last_5s += size

            if age <= 1:

                packets_last_1s += 1
                bytes_last_1s += size

        timing_valid = (
            record["training_timing_valid"]
            and record["first_seen"] is not None
            and record["iscx_last_seen"] is not None
        )
        if timing_valid:
            duration_microseconds = (
                record["iscx_last_seen"] - record["first_seen"]
            ).total_seconds() * 1_000_000
            if duration_microseconds > 0:
                model_packets_per_second = count / (duration_microseconds / 1_000_000)
                model_bytes_per_second = (
                    record["total_payload_bytes"]
                    / (duration_microseconds / 1_000_000)
                )
            else:
                model_packets_per_second = None
                model_bytes_per_second = None
            flowiat_summary = self._sample_summary(record["flowiat_values"])
            active_summary = self._sample_summary(record["active_values"])
            idle_summary = self._sample_summary(record["idle_values"])
        else:
            duration_microseconds = None
            model_packets_per_second = None
            model_bytes_per_second = None
            flowiat_summary = (None, None, None, None)
            active_summary = (None, None, None, None)
            idle_summary = (None, None, None, None)

        return {

            "flow_id": flow_id,
            "protocol": record.get("protocol"),
            "source_ip": record.get("source_ip"),
            "source_port": record.get("source_port"),
            "destination_ip": record.get("destination_ip"),
            "destination_port": record.get("destination_port"),

            "packet_count": count,
            "total_bytes": record["total_bytes"],
            "total_payload_bytes": record["total_payload_bytes"],

            "first_packet_timestamp": (
                record["first_seen"].isoformat()
                if record["first_seen"] is not None else None
            ),
            "last_packet_timestamp": (
                record["last_seen"].isoformat()
                if record["last_seen"] is not None else None
            ),
            "duration_seconds": duration,
            "active_packet_observation_duration_seconds": (
                record["active_observation_microseconds"] / 1_000_000
                + current_active_duration
            ),

            "average_packet_size": average_size,
            "min_packet_size": record["min_packet_size"],
            "max_packet_size": record["max_packet_size"],
            "std_packet_size": std_packet_size,

            "packets_per_second": packets_per_second,
            "bytes_per_second": bytes_per_second,

            "inbound_packets": record["inbound_packets"],
            "outbound_packets": record["outbound_packets"],
            "other_packets": record["other_packets"],

            "inbound_bytes": record["inbound_bytes"],
            "outbound_bytes": record["outbound_bytes"],
            "other_bytes": record["other_bytes"],
            "directional_byte_ratio": directional_byte_ratio,
            "bidirectional_ratio": bidirectional_ratio,
            "direction_changes": direction_changes,
            "packet_size_distribution": packet_distribution,
            "burst_frequency": burst_count,
            "idle_periods": idle_periods,
            "communication_periodicity": max(0.0, periodicity),
            "observation_count": count,
            "reliable_rate": bool(duration > 0 and count >= 2),

            "average_interarrival": average_interarrival,
            "std_interarrival": std_interarrival,
            "min_interarrival": record["min_interarrival"],
            "max_interarrival": record["max_interarrival"],

            "packets_last_1s": packets_last_1s,
            "bytes_last_1s": bytes_last_1s,

            "packets_last_5s": packets_last_5s,
            "bytes_last_5s": bytes_last_5s,

            "packet_size_sequence": list(
                record["packet_size_sequence"]
            ),

            "direction_sequence": list(
                record["direction_sequence"]
            ),

            "duration": duration_microseconds,
            "flowPktsPerSecond": model_packets_per_second,
            "flowBytesPerSecond": model_bytes_per_second,
            "min_flowiat": flowiat_summary[0],
            "mean_flowiat": flowiat_summary[1],
            "max_flowiat": flowiat_summary[2],
            "std_flowiat": flowiat_summary[3],
            "min_active": active_summary[0],
            "mean_active": active_summary[1],
            "max_active": active_summary[2],
            "std_active": active_summary[3],
            "min_idle": idle_summary[0],
            "mean_idle": idle_summary[1],
            "max_idle": idle_summary[2],
            "std_idle": idle_summary[3],
        }

    @staticmethod
    def _sample_summary(values):
        if not values:
            return None, None, None, None

        mean = sum(values) / len(values)
        if len(values) == 1:
            standard_deviation = 0.0
        else:
            variance = sum((value - mean) ** 2 for value in values) / (len(values) - 1)
            standard_deviation = sqrt(max(0.0, variance))
        return min(values), mean, max(values), standard_deviation
