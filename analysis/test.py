from analysis.service_identifier import identify_service

test_packets = [
    {
        "name": "HTTPS request",
        "protocol": "TCP",
        "src_port": 52146,
        "dst_port": 443
    },
    {
        "name": "HTTPS response",
        "protocol": "TCP",
        "src_port": 443,
        "dst_port": 52146
    },
    {
        "name": "DNS request",
        "protocol": "UDP",
        "src_port": 52146,
        "dst_port": 53
    },
    {
        "name": "SSH connection",
        "protocol": "TCP",
        "src_port": 52146,
        "dst_port": 22
    },
    {
        "name": "Unknown service",
        "protocol": "TCP",
        "src_port": 52146,
        "dst_port": 5555
    }
]

for packet in test_packets:

    result = identify_service(packet)

    print("\nTest:", packet["name"])
    print("Result:", result)


from analysis.service_identifier import detect_http

test_payloads = [
    b"GET /index.html HTTP/1.1\r\nHost: example.com",
    b"POST /login HTTP/1.1\r\nHost: example.com",
    b"HTTP/1.1 200 OK\r\nContent-Type: text/html",
    b"SSH-2.0-OpenSSH_9.0",
    b"\x16\x03\x01\x00\x50"
]

for payload in test_payloads:
    result = detect_http(payload)
    print("Payload:", payload[:30])
    print("HTTP detected:", result)
    print("-" * 40)

from analysis.service_identifier import identify_service

tests = [
    {
        "name": "HTTP on unusual port",
        "data": {
            "protocol": "TCP",
            "src_port": 52147,
            "dst_port": 52148,
            "payload_bytes": b"GET /index.html HTTP/1.1\r\n"
        }
    },
    {
        "name": "HTTPS on port 443",
        "data": {
            "protocol": "TCP",
            "src_port": 52147,
            "dst_port": 443,
            "payload_bytes": b"\x16\x03\x01\x00\x50"
        }
    },
    {
        "name": "SSH on port 22",
        "data": {
            "protocol": "TCP",
            "src_port": 22,
            "dst_port": 52147,
            "payload_bytes": b""
        }
    },
    {
        "name": "Unknown service",
        "data": {
            "protocol": "TCP",
            "src_port": 52147,
            "dst_port": 52148,
            "payload_bytes": b"random binary data"
        }
    }
]

for test in tests:
    print("\nTest:", test["name"])
    print("Result:", identify_service(test["data"]))
