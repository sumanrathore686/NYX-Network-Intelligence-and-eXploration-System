import unittest
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID
from scapy.all import Ether, IP, Raw, TCP, UDP
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.tls.all import (
    TLS,
    TLSCertificate,
    TLSClientHello,
    TLS_Ext_ALPN,
    TLS_Ext_ServerName,
    ProtocolName,
    ServerName,
)

from analysis.packet_inspector import inspect_packet


class PacketInspectorTests(unittest.TestCase):
    def test_tcp_fields_and_flags_are_available(self):
        packet = Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb") / IP(
            src="192.0.2.1", dst="198.51.100.2", ttl=42, id=17
        ) / TCP(
            sport=12345, dport=443, seq=123, ack=456, flags="SA", window=4096
        )
        details = inspect_packet(Ether(bytes(packet)), packet_index=3)
        layers = {layer["name"]: layer["fields"] for layer in details["protocol_layers"]}

        self.assertEqual(details["packet_number"], 3)
        self.assertEqual(details["capture_packet_index"], 3)
        self.assertEqual(details["captured_length"], len(bytes(packet)))
        self.assertEqual(layers["Ethernet"]["source_mac"], "00:11:22:33:44:55")
        self.assertEqual(layers["IPv4"]["ttl"], 42)
        self.assertEqual(layers["TCP"]["flags"], "SA")
        self.assertEqual(layers["TCP"]["sequence"], 123)
        self.assertEqual(details["payload_kind"], "no_transport_payload")

    def test_dns_query_and_answers_are_extracted(self):
        query = Ether() / IP() / UDP(sport=53000, dport=53) / DNS(
            id=9, qr=0, qd=DNSQR(qname="example.test", qtype="A")
        )
        response = Ether() / IP() / UDP(sport=53, dport=53000) / DNS(
            id=9,
            qr=1,
            qd=DNSQR(qname="example.test", qtype="A"),
            an=DNSRR(rrname="example.test", type="A", rdata="198.51.100.2"),
        )
        query_details = inspect_packet(Ether(bytes(query)))
        response_details = inspect_packet(Ether(bytes(response)))

        self.assertEqual(query_details["dns_query"], "example.test")
        self.assertEqual(query_details["application_metadata"], {})
        self.assertEqual(
            response_details["dns_answers"],
            [{"type": "A", "value": "198.51.100.2"}],
        )
        self.assertEqual(response_details["payload_kind"], "readable_protocol_metadata")

    def test_http_metadata_redacts_sensitive_headers_from_preview(self):
        payload = (
            b"GET /health HTTP/1.1\r\nHost: example.test\r\n"
            b"Cookie: session=private\r\nAuthorization: Bearer private\r\n\r\n"
        )
        packet = Ether() / IP() / TCP(sport=40000, dport=80) / Raw(payload)
        details = inspect_packet(Ether(bytes(packet)))
        metadata = details["application_metadata"]["http"]
        preview = details["payload_preview"]

        self.assertEqual(metadata["method"], "GET")
        self.assertEqual(metadata["host"], "example.test")
        self.assertEqual(set(metadata["redacted_headers"]), {"Cookie", "Authorization"})
        self.assertNotIn("private", preview["ascii"])
        self.assertEqual(details["payload_kind"], "readable_plaintext")

    def test_tls_client_hello_sni_and_alpn_are_metadata_not_decryption(self):
        client_hello = TLS(
            msg=TLSClientHello(ext=[
                TLS_Ext_ServerName(servernames=[
                    ServerName(servername=b"example.test"),
                ]),
                TLS_Ext_ALPN(protocols=[
                    ProtocolName(protocol=b"h2"),
                    ProtocolName(protocol=b"http/1.1"),
                ]),
            ])
        )
        packet = Ether() / IP() / TCP(sport=40000, dport=443) / client_hello
        details = inspect_packet(Ether(bytes(packet)))
        tls = details["application_metadata"]["tls"]

        self.assertEqual(tls["handshake_type"], "ClientHello")
        self.assertEqual(tls["server_name"], "example.test")
        self.assertEqual(tls["alpn"], ["h2", "http/1.1"])
        self.assertEqual(details["payload_kind"], "encrypted_or_tls_handshake")

    def test_tls_record_is_marked_encrypted_and_preview_is_bounded(self):
        payload = b"\x17\x03\x03" + (200).to_bytes(2, "big") + bytes(range(200))
        packet = Ether() / IP() / TCP(sport=40000, dport=443) / Raw(payload)
        details = inspect_packet(Ether(bytes(packet)))

        self.assertEqual(details["payload_kind"], "encrypted_or_tls_handshake")
        self.assertEqual(details["payload_preview"]["preview_length"], 64)
        self.assertTrue(details["payload_preview"]["truncated"])

    def test_tls_certificate_metadata_is_visible_without_claiming_decryption(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.test")])
        now = datetime.now(timezone.utc)
        certificate = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(7)
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=1))
            .add_extension(
                x509.SubjectAlternativeName([x509.DNSName("example.test")]),
                critical=False,
            )
            .sign(key, hashes.SHA256())
        )
        encoded_certificate = certificate.public_bytes(Encoding.DER)
        tls = TLS(msg=TLSCertificate(certs=[(len(encoded_certificate), encoded_certificate)]))
        packet = Ether() / IP() / TCP(sport=443, dport=40000) / tls

        details = inspect_packet(Ether(bytes(packet)))
        tls_metadata = details["application_metadata"]["tls"]

        self.assertEqual(tls_metadata["certificate_count"], 1)
        self.assertEqual(
            tls_metadata["visible_certificates"][0]["subject"], "CN=example.test"
        )
        self.assertEqual(
            tls_metadata["visible_certificates"][0]["subject_alt_names"],
            ["example.test"],
        )

    def test_dhcp_message_and_configuration_options_are_extracted(self):
        packet = (
            Ether()
            / IP(src="0.0.0.0", dst="255.255.255.255")
            / UDP(sport=68, dport=67)
            / BOOTP(op=1, yiaddr="192.0.2.3")
            / DHCP(options=[
                ("message-type", "discover"),
                ("hostname", "nyx-test"),
                ("end"),
            ])
        )
        details = inspect_packet(Ether(bytes(packet)))
        dhcp = details["application_metadata"]["dhcp"]

        self.assertEqual(dhcp["message_type"], 1)
        self.assertEqual(dhcp["your_ip"], "192.0.2.3")
        self.assertEqual(dhcp["options"]["hostname"], "nyx-test")


if __name__ == "__main__":
    unittest.main()
