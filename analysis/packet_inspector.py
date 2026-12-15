import re
from datetime import datetime

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from scapy.layers.dns import DNS
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.layers.tls.all import TLS, TLSClientHello, TLSCertificate

from analysis.packet_parser import analyze_packet


_HTTP_METHODS = (
    b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ",
    b"PATCH ", b"CONNECT ", b"TRACE ",
)
_SENSITIVE_HEADERS = {
    b"authorization", b"proxy-authorization", b"cookie", b"set-cookie",
}
_TLS_RECORD_PREFIX = re.compile(rb"^\x16\x03[\x00-\x04]")
_PREVIEW_BYTES = 64


def _safe_text(value, limit=160):
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="replace")
    return str(value)[:limit]


def _format_tcp_options(options):
    formatted = []
    for name, value in options:
        if isinstance(value, bytes):
            value = value.hex()
        formatted.append({"name": _safe_text(name, 40), "value": _safe_text(value)})
    return formatted


def _decode_alpn(value):
    if not isinstance(value, bytes):
        return [_safe_text(value, 64)]
    protocols = []
    offset = 0
    while offset < len(value):
        length = value[offset]
        offset += 1
        if length == 0 or offset + length > len(value):
            return [_safe_text(value, 64)]
        protocols.append(_safe_text(value[offset:offset + length], 64))
        offset += length
    return protocols


def _http_metadata(payload):
    first_line = payload.split(b"\r\n", 1)[0][:2048]
    if not first_line.startswith(_HTTP_METHODS) and not first_line.startswith(
        (b"HTTP/1.0 ", b"HTTP/1.1 ", b"HTTP/2 ")
    ):
        return None

    text = payload[:16384].decode("iso-8859-1", errors="replace")
    lines = text.split("\r\n")
    start = lines[0]
    metadata = {"headers": []}
    request = re.match(r"^([A-Z]+) ([^ ]+) HTTP/\d(?:\.\d)?$", start)
    response = re.match(r"^HTTP/\d(?:\.\d)? ([0-9]{3})(?: (.*))?$", start)
    if request:
        metadata.update({
            "kind": "request",
            "method": request.group(1),
            "path": request.group(2)[:2048],
        })
    elif response:
        metadata.update({
            "kind": "response",
            "status_code": int(response.group(1)),
            "reason": (response.group(2) or "")[:160],
        })

    for line in lines[1:129]:
        if not line or ":" not in line:
            continue
        name, value = line.split(":", 1)
        name_bytes = name.strip().encode("ascii", errors="ignore").lower()
        if name_bytes in _SENSITIVE_HEADERS:
            continue
        clean_value = value.strip()[:160]
        metadata["headers"].append({"name": name.strip()[:80], "value": clean_value})
        lower_name = name.lower().strip()
        if lower_name == "host":
            metadata["host"] = clean_value
        elif lower_name == "content-type":
            metadata["content_type"] = clean_value
    metadata["redacted_headers"] = [
        _safe_text(line.split(b":", 1)[0], 80)
        for line in payload[:16384].split(b"\r\n")
        if b":" in line
        and line.split(b":", 1)[0].strip().lower() in _SENSITIVE_HEADERS
    ]
    return metadata


def _tls_metadata(packet, payload):
    tls_packet = packet.getlayer(TLS)
    if tls_packet is None and _TLS_RECORD_PREFIX.match(payload):
        try:
            tls_packet = TLS(payload)
        except (ValueError, TypeError, IndexError):
            return None
    if tls_packet is None:
        return None

    result = {
        "record_version": _safe_text(getattr(tls_packet, "version", "unknown"), 32),
        "handshake_type": None,
        "server_name": None,
        "alpn": [],
        "supported_versions": [],
        "certificate_count": 0,
    }
    hello = tls_packet.getlayer(TLSClientHello)
    if hello is not None:
        result["handshake_type"] = "ClientHello"
        for extension in getattr(hello, "ext", []) or []:
            extension_name = type(extension).__name__
            if extension_name == "TLS_Ext_ServerName":
                for server_name in getattr(extension, "servernames", []) or []:
                    name = getattr(server_name, "servername", None)
                    if name:
                        result["server_name"] = _safe_text(name, 253)
            elif extension_name == "TLS_Ext_ALPN":
                for item in (getattr(extension, "protocols", []) or [])[:16]:
                    result["alpn"].extend(
                        _decode_alpn(getattr(item, "protocol", item))
                    )
            elif "SupportedVersion" in extension_name:
                versions = getattr(extension, "versions", []) or []
                result["supported_versions"].extend(
                    _safe_text(version, 32) for version in versions[:16]
                )
    certificates = []
    certificate_layer = tls_packet.getlayer(TLSCertificate)
    if certificate_layer is not None:
        for encoded_certificate in (getattr(certificate_layer, "certs", []) or [])[:8]:
            certificate_value = (
                encoded_certificate[1]
                if isinstance(encoded_certificate, tuple) and len(encoded_certificate) == 2
                else encoded_certificate
            )
            encoded_der = getattr(certificate_value, "der", certificate_value)
            try:
                certificate = x509.load_der_x509_certificate(bytes(encoded_der))
            except (ValueError, TypeError, UnsupportedAlgorithm):
                continue
            san_extension = None
            try:
                san_extension = certificate.extensions.get_extension_for_class(
                    x509.SubjectAlternativeName
                ).value
            except (x509.ExtensionNotFound, ValueError):
                pass
            valid_from = getattr(certificate, "not_valid_before_utc", None)
            valid_until = getattr(certificate, "not_valid_after_utc", None)
            if valid_from is None:
                valid_from = certificate.not_valid_before
            if valid_until is None:
                valid_until = certificate.not_valid_after
            certificates.append({
                "subject": _safe_text(certificate.subject.rfc4514_string(), 512),
                "issuer": _safe_text(certificate.issuer.rfc4514_string(), 512),
                "serial_number_hex": format(certificate.serial_number, "x"),
                "valid_from": valid_from.isoformat(),
                "valid_until": valid_until.isoformat(),
                "subject_alt_names": (
                    [_safe_text(name, 253) for name in san_extension.get_values_for_type(x509.DNSName)[:16]]
                    if san_extension is not None else []
                ),
            })
    result["certificate_count"] = len(
        getattr(certificate_layer, "certs", []) or []
    ) if certificate_layer is not None else 0
    result["visible_certificates"] = certificates
    return result


def _dhcp_metadata(packet):
    dhcp = packet.getlayer("DHCP")
    bootp = packet.getlayer("BOOTP")
    if dhcp is None or bootp is None:
        return None
    options = {}
    for item in getattr(dhcp, "options", []) or []:
        if not isinstance(item, tuple) or len(item) < 2:
            continue
        name, value = item[0], item[1]
        if name not in {
            "message-type", "hostname", "requested_addr", "lease_time",
            "router", "name_server", "domain", "server_id",
        }:
            continue
        if isinstance(value, bytes):
            value = value.decode("utf-8", errors="replace")
        elif isinstance(value, (list, tuple)):
            value = [_safe_text(part, 100) for part in value[:8]]
        options[str(name)] = value if isinstance(value, (int, float, str, list)) else _safe_text(value)
    return {
        "message_type": options.get("message-type"),
        "client_ip": _safe_text(getattr(bootp, "ciaddr", "")),
        "your_ip": _safe_text(getattr(bootp, "yiaddr", "")),
        "server_ip": _safe_text(getattr(bootp, "siaddr", "")),
        "relay_ip": _safe_text(getattr(bootp, "giaddr", "")),
        "options": options,
    }


def _payload_preview(payload, http):
    preview = payload
    if http is not None:
        lines = []
        for line in payload[:16384].split(b"\r\n"):
            if b":" in line and line.split(b":", 1)[0].strip().lower() in _SENSITIVE_HEADERS:
                lines.append(line.split(b":", 1)[0] + b": [REDACTED]")
            else:
                lines.append(line)
        preview = b"\r\n".join(lines)
    preview = preview[:_PREVIEW_BYTES]
    ascii_text = "".join(chr(byte) if 32 <= byte <= 126 else "." for byte in preview)
    return {
        "hex": preview.hex(" "),
        "ascii": ascii_text,
        "preview_length": len(preview),
        "truncated": len(payload) > len(preview),
    }


def inspect_packet(packet, packet_index=None, first_timestamp=None):
    """Return bounded, JSON-safe protocol metadata for one captured packet."""
    data = analyze_packet(packet, payload_preview=False)
    payload = data.pop("payload_bytes", b"")
    data.pop("payload_hex", None)
    data.pop("payload_ascii", None)
    data["capture_packet_index"] = packet_index
    if packet_index is not None:
        data["packet_number"] = packet_index
    data["captured_length"] = len(bytes(packet))
    data["frame_length"] = int(getattr(packet, "wirelen", None) or len(bytes(packet)))
    data["relative_timestamp_seconds"] = (
        round(float(packet.time) - float(first_timestamp), 6)
        if first_timestamp is not None else None
    )
    layers = [{
        "name": "Frame",
        "fields": {
            "packet_number": data["packet_number"],
            "capture_packet_index": packet_index,
            "timestamp": data["timestamp"],
            "relative_timestamp_seconds": data["relative_timestamp_seconds"],
            "frame_length": data["frame_length"],
            "captured_length": data["captured_length"],
        },
    }]
    if Ether in packet:
        ether = packet[Ether]
        layers.append({
            "name": "Ethernet",
            "fields": {
                "source_mac": ether.src,
                "destination_mac": ether.dst,
                "ethertype": f"0x{int(ether.type):04x}",
                "frame_length": data["frame_length"],
                "captured_length": data["captured_length"],
            },
        })
    if IP in packet:
        ip = packet[IP]
        layers.append({
            "name": "IPv4",
            "fields": {
                "source": ip.src,
                "destination": ip.dst,
                "version": int(ip.version),
                "header_length_bytes": int(ip.ihl or 0) * 4,
                "ttl": int(ip.ttl),
                "total_length": int(ip.len or 0),
                "identification": int(ip.id),
                "flags": str(ip.flags),
                "fragment_offset": int(ip.frag),
                "protocol": int(ip.proto),
                "header_checksum": f"0x{int(ip.chksum or 0):04x}",
            },
        })
    elif IPv6 in packet:
        ip6 = packet[IPv6]
        layers.append({
            "name": "IPv6",
            "fields": {
                "source": ip6.src,
                "destination": ip6.dst,
                "version": int(ip6.version),
                "hop_limit": int(ip6.hlim),
                "payload_length": int(ip6.plen or 0),
                "next_header": int(ip6.nh),
                "flow_label": int(ip6.fl),
            },
        })
    if TCP in packet:
        tcp = packet[TCP]
        layers.append({
            "name": "TCP",
            "fields": {
                "source_port": int(tcp.sport),
                "destination_port": int(tcp.dport),
                "sequence": int(tcp.seq),
                "acknowledgment": int(tcp.ack),
                "header_length_bytes": int(tcp.dataofs or 0) * 4,
                "window": int(tcp.window),
                "flags": str(tcp.flags),
                "checksum": f"0x{int(tcp.chksum or 0):04x}",
                "options": _format_tcp_options(tcp.options or []),
            },
        })
        payload = bytes(tcp.payload)
    elif UDP in packet:
        udp = packet[UDP]
        layers.append({
            "name": "UDP",
            "fields": {
                "source_port": int(udp.sport),
                "destination_port": int(udp.dport),
                "length": int(udp.len or 0),
                "checksum": f"0x{int(udp.chksum or 0):04x}",
            },
        })
        payload = bytes(udp.payload)
    if ARP in packet:
        arp = packet[ARP]
        layers.append({
            "name": "ARP",
            "fields": {
                "operation": int(arp.op),
                "sender_ip": arp.psrc,
                "target_ip": arp.pdst,
                "sender_mac": arp.hwsrc,
                "target_mac": arp.hwdst,
            },
        })

    http = _http_metadata(payload)
    tls = _tls_metadata(packet, payload)
    dhcp = _dhcp_metadata(packet)
    if DNS in packet:
        dns_fields = {
            "query_name": data.get("dns_query"),
            "query_type": data.get("dns_query_type"),
            "message_type": data.get("dns_type"),
            "answers": data.get("dns_answers", []),
            "response_code": int(packet[DNS].rcode),
        }
        layers.append({"name": "DNS", "fields": dns_fields})
    if dhcp:
        layers.append({"name": "DHCP", "fields": dhcp})
    if http:
        layers.append({"name": "HTTP", "fields": http})
    if tls:
        layers.append({"name": "TLS", "fields": tls})

    if http:
        payload_kind = "readable_plaintext"
    elif tls or _TLS_RECORD_PREFIX.match(payload):
        payload_kind = "encrypted_or_tls_handshake"
    elif DNS in packet or dhcp:
        payload_kind = "readable_protocol_metadata"
    elif payload:
        payload_kind = "unknown_or_unsupported"
    else:
        payload_kind = "no_transport_payload"

    data["payload_length"] = len(payload)
    data["payload_kind"] = payload_kind
    data["payload_preview"] = _payload_preview(payload, http) if payload else None
    data["application_metadata"] = {
        name: value
        for name, value in (("http", http), ("tls", tls), ("dhcp", dhcp))
        if value is not None
    }
    data["protocol_layers"] = layers
    data["timestamp"] = datetime.fromtimestamp(float(packet.time)).astimezone().isoformat()
    return data
