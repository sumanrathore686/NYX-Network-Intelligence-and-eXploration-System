from pathlib import Path
import uuid

from scapy.all import PcapReader

from analysis.packet_inspector import inspect_packet


def prune_pcap_files(directory, keep):
    pcap_dir = Path(directory)
    if not pcap_dir.is_dir():
        return
    valid_paths = []
    for path in pcap_dir.glob("*.pcap"):
        try:
            uuid.UUID(path.stem)
        except ValueError:
            continue
        valid_paths.append(path)
    valid_paths.sort(key=lambda path: path.stat().st_mtime, reverse=True)
    for expired in valid_paths[max(0, keep):]:
        expired.unlink()


def inspect_pcap_packet(path, packet_index):
    if not isinstance(packet_index, int) or packet_index < 1:
        raise ValueError("packet_index must be a positive integer.")
    first_timestamp = None
    with PcapReader(str(Path(path))) as reader:
        for index, packet in enumerate(reader, start=1):
            timestamp = float(packet.time)
            if first_timestamp is None:
                first_timestamp = timestamp
            if index == packet_index:
                return inspect_packet(
                    packet,
                    packet_index=packet_index,
                    first_timestamp=first_timestamp,
                )
    raise IndexError("The requested packet is not present in this capture.")
