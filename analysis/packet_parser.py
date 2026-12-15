from datetime import datetime

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6Unknown, IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw
from scapy.compat import raw


packet_count = 0


def analyze_packet(packet, payload_preview=False):
    """Convert a Scapy packet into structured metadata.

    Raw payload bytes are retained only for in-process signature checks.  HEX/ASCII
    previews are optional and should not be persisted by callers.
    """
    if isinstance(packet, (bytes, bytearray)):
        packet = Ether(bytes(packet))
    elif not hasattr(packet, "__len__"):
        packet = Ether(raw(bytes(packet)))

    global packet_count
    packet_count += 1

    try:
        timestamp = datetime.fromtimestamp(float(packet.time))
    except (AttributeError, TypeError, ValueError, OverflowError):
        timestamp = datetime.now()

    packet_data = {
        "packet_number": packet_count,
        "timestamp": timestamp.isoformat(),
        "size": len(packet),
        "payload_bytes": b"",
        "payload_length": 0,
    }

    if Ether in packet:
        ether = packet[Ether]
        packet_data.update({
            "src_mac": ether.src,
            "dst_mac": ether.dst,
            "ether_type": ether.type,
        })

    if IPv6 in packet:
        ip = packet[IPv6]
        packet_data.update({
            "ip_version": 6,
            "src_ip": ip.src,
            "dst_ip": ip.dst,
        })
    elif IP in packet:
        ip = packet[IP]
        packet_data.update({
            "ip_version": 4,
            "src_ip": ip.src,
            "dst_ip": ip.dst,
        })

    if TCP in packet:
        tcp = packet[TCP]
        packet_data.update({
            "protocol": "TCP",
            "src_port": int(tcp.sport),
            "dst_port": int(tcp.dport),
            "tcp_flags": str(tcp.flags),
            "tcp_seq": int(tcp.seq),
            "tcp_ack": int(tcp.ack),
        })
    elif UDP in packet:
        udp = packet[UDP]
        packet_data.update({
            "protocol": "UDP",
            "src_port": int(udp.sport),
            "dst_port": int(udp.dport),
        })

    if ICMP in packet:
        packet_data["protocol"] = "ICMP"
        packet_data["icmp_type"] = int(packet[ICMP].type)
        packet_data["icmp_code"] = int(packet[ICMP].code)
    elif ICMPv6Unknown in packet:
        packet_data["protocol"] = "ICMPv6"

    payload = b""
    if TCP in packet:
        payload = bytes(packet[TCP].payload)
    elif UDP in packet:
        payload = bytes(packet[UDP].payload)

    packet_data["payload_length"] = len(payload)
    packet_data["payload_bytes"] = payload

    if payload_preview and payload:
        preview = payload[:64]
        packet_data["payload_hex"] = preview.hex(" ")
        packet_data["payload_ascii"] = preview.decode("ascii", errors="replace")

    if DNS in packet:
        dns = packet[DNS]
        packet_data["is_dns"] = True
        packet_data["dns_type"] = "Query" if dns.qr == 0 else "Response"

        if dns.qd and DNSQR in packet:
            qname = packet[DNSQR].qname
            if isinstance(qname, bytes):
                qname = qname.decode("utf-8", errors="replace")
            packet_data["dns_query"] = str(qname).rstrip(".")
            try:
                packet_data["dns_query_type"] = int(packet[DNSQR].qtype)
            except (AttributeError, TypeError, ValueError):
                packet_data["dns_query_type"] = None

        packet_data["dns_answers"] = []
        if dns.qr == 1 and dns.an:
            for answer in dns.an:
                record_type = getattr(answer, "type", None)
                value = getattr(answer, "rdata", None)
                if record_type == 1:
                    record = {"type": "A", "value": str(value)}
                elif record_type == 28:
                    record = {"type": "AAAA", "value": str(value)}
                elif record_type == 5:
                    if isinstance(value, bytes):
                        value = value.decode("utf-8", errors="replace")
                    record = {"type": "CNAME", "value": str(value).rstrip(".")}
                elif record_type is not None:
                    if isinstance(value, bytes):
                        value = value.decode("utf-8", errors="replace")
                    record = {"type": str(record_type), "value": str(value)}
                else:
                    continue
                packet_data["dns_answers"].append(record)

    if ARP in packet:
        arp = packet[ARP]
        packet_data.update({
            "protocol": "ARP",
            "arp_operation": int(arp.op),
            "sender_ip": arp.psrc,
            "target_ip": arp.pdst,
            "src_ip": arp.psrc,
            "dst_ip": arp.pdst,
        })

    return packet_data
