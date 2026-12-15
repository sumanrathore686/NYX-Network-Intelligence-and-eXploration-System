KNOWN_SERVICES = {
    ("TCP", 80): "HTTP",
    ("TCP", 443): "HTTPS",
    ("UDP", 443): "QUIC",
    ("TCP", 22): "SSH",
    ("TCP", 21): "FTP",
    ("TCP", 25): "SMTP",
    ("TCP", 53): "DNS",
    ("UDP", 53): "DNS",
    ("UDP", 67): "DHCP",
    ("UDP", 68): "DHCP",
    ("UDP", 123): "NTP",
    ("TCP", 3389): "RDP",
    ("TCP", 445): "SMB",
}

TLS_SIGNATURES = (b"\x16\x03\x01", b"\x16\x03\x02", b"\x16\x03\x03", b"\x16\x03\x04")


def detect_http(payload):
    if not payload:
        return False
    signatures = (
        b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ",
        b"OPTIONS ", b"PATCH ", b"HTTP/1.0 ", b"HTTP/1.1 ",
    )
    return payload.startswith(signatures)


def detect_tls(payload):
    return bool(payload) and payload.startswith(TLS_SIGNATURES)


def detect_ssh(payload):
    return bool(payload) and payload.startswith(b"SSH-")


def detect_quic(payload):
    """Conservative observable QUIC heuristic, not a definitive decoder."""
    return bool(payload) and len(payload) >= 20 and payload[0] & 0xC0 == 0xC0


def identify_service(packet_data):
    protocol = str(packet_data.get("protocol", "")).upper()
    source_port = packet_data.get("src_port")
    destination_port = packet_data.get("dst_port")
    payload = packet_data.get("payload_bytes", b"")

    if packet_data.get("is_dns"):
        return {
            "service": "DNS",
            "matched_port": source_port or destination_port,
            "confidence": "Metadata-based",
            "detection_method": "DNS Metadata",
        }
    if detect_tls(payload):
        return {
            "service": "HTTPS",
            "matched_port": destination_port or source_port,
            "confidence": "Signature-indicative",
            "detection_method": "TLS Record Signature",
        }
    if detect_ssh(payload):
        return {
            "service": "SSH",
            "matched_port": destination_port or source_port,
            "confidence": "Signature-indicative",
            "detection_method": "SSH Banner",
        }
    quic_signature = protocol == "UDP" and detect_quic(payload)
    quic_port = protocol == "UDP" and 443 in (source_port, destination_port)
    if quic_signature or quic_port:
        return {
            "service": "QUIC",
            "matched_port": 443,
            "confidence": "Signature-indicative" if quic_signature else "Port-based",
            "detection_method": "QUIC or UDP/443 Metadata",
        }
    if protocol == "TCP" and detect_http(payload):
        return {
            "service": "HTTP",
            "matched_port": None,
            "confidence": "Signature-based",
            "detection_method": "Payload Signatures",
        }
    for port in (source_port, destination_port):
        if port is None:
            continue
        service = KNOWN_SERVICES.get((protocol, port))
        if service:
            return {
                "service": service,
                "matched_port": port,
                "confidence": "Port-based",
                "detection_method": "Port Mapping",
            }
    return {
        "service": "UNKNOWN",
        "matched_port": None,
        "confidence": "Unidentified",
        "detection_method": "No Match",
    }
