
from datetime import datetime
from math import ceil


class TrafficCharacteristics:

    def __init__(self, active_observation_timeout_seconds=5):

        self.total_packets = 0
        self.total_bytes = 0
        self.active_observation_timeout_seconds = active_observation_timeout_seconds
        self.active_packet_observation_duration = 0.0

        self.min_packet_size = None
        self.max_packet_size = 0

        self.first_packet_time = None
        self.last_packet_time = None
        self.previous_packet_time = None

        self.total_inter_packet_time = 0
        self.inter_packet_count = 0

        self.inbound_bytes = 0
        self.outbound_bytes = 0
        self.host_local_bytes = 0
        self.other_bytes = 0
        self.packet_size_distribution = {
            "0-63 B": 0,
            "64-127 B": 0,
            "128-255 B": 0,
            "256-511 B": 0,
            "512-1023 B": 0,
            "1024-1517 B": 0,
            ">1517 B": 0,
        }
        self.inter_packet_gap_distribution = {
            "0-0.1 s": 0,
            "0.1-1 s": 0,
            "1-5 s": 0,
            ">5 s": 0,
            "Out of order": 0,
        }
        self.packet_rate_buckets = {}

    def update(self, packet_data, direction):

        size = packet_data.get("size", 0)
        value = packet_data["timestamp"]
        timestamp = value if isinstance(value, datetime) else datetime.fromisoformat(
            str(value).replace("Z", "+00:00")
        )

        # Update packet and byte counts
        self.total_packets += 1
        self.total_bytes += size
        size_bucket = (
            "0-63 B" if size < 64 else
            "64-127 B" if size < 128 else
            "128-255 B" if size < 256 else
            "256-511 B" if size < 512 else
            "512-1023 B" if size < 1024 else
            "1024-1517 B" if size <= 1517 else
            ">1517 B"
        )
        self.packet_size_distribution[size_bucket] += 1

        # Update minimum packet size
        if self.min_packet_size is None or size < self.min_packet_size:
            self.min_packet_size = size

        # Update maximum packet size
        if size > self.max_packet_size:
            self.max_packet_size = size

        # Record first packet time
        if self.first_packet_time is None:
            self.first_packet_time = timestamp

        # Calculate time gap between consecutive packets
        if self.previous_packet_time is not None:

            gap = (
                timestamp - self.previous_packet_time
            ).total_seconds()

            self.total_inter_packet_time += gap
            self.inter_packet_count += 1
            gap_bucket = (
                "Out of order" if gap < 0 else
                "0-0.1 s" if gap <= 0.1 else
                "0.1-1 s" if gap <= 1 else
                "1-5 s" if gap <= 5 else
                ">5 s"
            )
            self.inter_packet_gap_distribution[gap_bucket] += 1
            if 0 <= gap <= self.active_observation_timeout_seconds:
                self.active_packet_observation_duration += gap

        # Update timestamps
        self.last_packet_time = timestamp
        self.previous_packet_time = timestamp
        if self.first_packet_time is not None:
            offset_seconds = max(
                0, int((timestamp - self.first_packet_time).total_seconds())
            )
            bucket = self.packet_rate_buckets.setdefault(
                offset_seconds, {"packet_count": 0, "byte_count": 0}
            )
            bucket["packet_count"] += 1
            bucket["byte_count"] += size

        # Track bytes according to traffic direction
        if direction == "Inbound":
            self.inbound_bytes += size

        elif direction == "Outbound":
            self.outbound_bytes += size

        elif direction == "Host-local":
            self.host_local_bytes += size

        else:
            self.other_bytes += size

    def get_summary(self, capture_start=None, capture_end=None):
        wall_clock_duration = None
        if capture_start is not None and capture_end is not None:
            start = self._as_datetime(capture_start)
            end = self._as_datetime(capture_end)
            wall_clock_duration = max(0.0, (end - start).total_seconds())

        # Calculate average packet size
        average_size = 0

        if self.total_packets > 0:
            average_size = self.total_bytes / self.total_packets

        # Calculate average packet arrival gap
        average_gap = 0

        if self.inter_packet_count > 0:
            average_gap = (
                self.total_inter_packet_time / self.inter_packet_count
            )

        whole_capture_packet_rate = (
            self.total_packets / wall_clock_duration
            if wall_clock_duration is not None and wall_clock_duration > 0
            else 0
        )
        active_observation_packet_rate = (
            self.total_packets / self.active_packet_observation_duration
            if self.active_packet_observation_duration > 0
            else 0
        )
        packet_span_seconds = (
            max(0, int((self.last_packet_time - self.first_packet_time).total_seconds()))
            if self.first_packet_time is not None and self.last_packet_time is not None
            else 0
        )
        timeline_interval_seconds = max(1, ceil((packet_span_seconds + 1) / 60))
        timeline_size = (
            min(60, packet_span_seconds // timeline_interval_seconds + 1)
            if self.packet_rate_buckets else 0
        )
        packet_rate_timeline = [
            {
                "offset_seconds": index * timeline_interval_seconds,
                "packet_count": 0,
                "byte_count": 0,
            }
            for index in range(timeline_size)
        ]
        for offset, bucket in self.packet_rate_buckets.items():
            index = min(timeline_size - 1, offset // timeline_interval_seconds)
            packet_rate_timeline[index]["packet_count"] += bucket["packet_count"]
            packet_rate_timeline[index]["byte_count"] += bucket["byte_count"]

        return {
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "capture_wall_clock_duration_seconds": (
                round(wall_clock_duration, 3)
                if wall_clock_duration is not None else None
            ),
            "capture_active_packet_observation_duration_seconds": round(
                self.active_packet_observation_duration, 3
            ),
            "average_packet_size": round(average_size, 2),
            "minimum_packet_size": self.min_packet_size or 0,
            "maximum_packet_size": self.max_packet_size,
            "average_inter_packet_time": round(average_gap, 4),
            "whole_capture_packet_rate_per_second": round(
                whole_capture_packet_rate, 2
            ),
            "capture_active_observation_packet_rate_per_second": round(
                active_observation_packet_rate, 2
            ),
            "packet_size_distribution": dict(self.packet_size_distribution),
            "inter_packet_gap_distribution": dict(
                self.inter_packet_gap_distribution
            ),
            "packet_rate_timeline": packet_rate_timeline,
            "packet_rate_timeline_interval_seconds": timeline_interval_seconds,
            "packet_rate_timeline_duration_seconds": packet_span_seconds,
            "inbound_bytes": self.inbound_bytes,
            "outbound_bytes": self.outbound_bytes,
            "host_local_bytes": self.host_local_bytes,
            "other_bytes": self.other_bytes
        }

    @staticmethod
    def _as_datetime(value):
        if isinstance(value, datetime):
            return value
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
