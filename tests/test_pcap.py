import struct
import unittest

from sentinelnet.generator import (CLIENT, CLIENT_MAC, DNS_SERVER, GATEWAY,
                                   GATEWAY_MAC, WEB, arp, dns_query, ethernet,
                                   icmp_echo, ipv4, tcp, udp)
from sentinelnet.pcap import (PcapError, parse_packet, parse_pcap_bytes,
                              write_pcap_bytes)


def frame_ipv4(proto, payload, src=CLIENT, dst=WEB, **kw):
    return ethernet(GATEWAY_MAC, CLIENT_MAC, 0x0800, ipv4(src, dst, proto, payload), **kw)


class ParserTests(unittest.TestCase):
    def parse_one(self, frame):
        result = parse_pcap_bytes(write_pcap_bytes([(1_700_000_000.5, frame)]))
        self.assertEqual(result.skipped_malformed, 0)
        self.assertEqual(len(result.packets), 1)
        return result.packets[0]

    def test_tcp_syn_flags_and_ports(self):
        p = self.parse_one(frame_ipv4(6, tcp(CLIENT, WEB, 12345, 443, 0x02)))
        self.assertEqual((p.protocol, p.application), ("TCP", "HTTPS"))
        self.assertEqual((p.src_port, p.dst_port, p.tcp_flags), (12345, 443, "SYN"))
        self.assertEqual((p.src_ip, p.dst_ip), (CLIENT, WEB))

    def test_tcp_syn_ack_flags(self):
        p = self.parse_one(frame_ipv4(6, tcp(WEB, CLIENT, 443, 12345, 0x12), src=WEB, dst=CLIENT))
        self.assertEqual(p.tcp_flags, "SYN+ACK")

    def test_udp_dns_query(self):
        p = self.parse_one(frame_ipv4(17, udp(CLIENT, DNS_SERVER, 53000, 53,
                                              dns_query("www.example.test", 28)),
                                      dst=DNS_SERVER))
        self.assertEqual((p.application, p.dns_query, p.dns_qtype),
                         ("DNS", "www.example.test", "AAAA"))

    def test_http_method_and_host_only(self):
        body = (b"POST /login?secret=1 HTTP/1.1\r\nHost: demo.example.test\r\n"
                b"Authorization: Basic c2VjcmV0\r\n\r\npassword=hunter2")
        p = self.parse_one(frame_ipv4(6, tcp(CLIENT, WEB, 51000, 80, 0x18, body)))
        self.assertEqual((p.application, p.http_method, p.http_host),
                         ("HTTP", "POST", "demo.example.test"))
        stored = str(p.to_dict())
        for secret in ("hunter2", "c2VjcmV0", "secret=1", "/login"):
            self.assertNotIn(secret, stored)

    def test_non_http_on_port_80_not_labelled_http(self):
        p = self.parse_one(frame_ipv4(6, tcp(CLIENT, WEB, 51000, 80, 0x18, b"\x00\x01binary")))
        self.assertEqual(p.application, "")

    def test_icmp_echo(self):
        p = self.parse_one(frame_ipv4(1, icmp_echo(), dst=GATEWAY))
        self.assertEqual((p.protocol, p.icmp_type, p.icmp_code), ("ICMP", 8, 0))

    def test_arp_request(self):
        p = self.parse_one(ethernet(GATEWAY_MAC, CLIENT_MAC, 0x0806, arp(CLIENT, GATEWAY)))
        self.assertEqual((p.protocol, p.arp_operation, p.src_ip, p.dst_ip),
                         ("ARP", 1, CLIENT, GATEWAY))

    def test_vlan_tag(self):
        p = self.parse_one(frame_ipv4(17, udp(CLIENT, DNS_SERVER, 1, 53,
                                              dns_query("a.example.test")),
                                      dst=DNS_SERVER, vlan=42))
        self.assertEqual(p.vlan_id, 42)
        self.assertEqual(p.dns_query, "a.example.test")

    def test_ipv6_udp_dns(self):
        import ipaddress
        src, dst = "2001:db8::1", "2001:db8::53"
        payload = struct.pack(">HHHH", 53000, 53, 8 + len(dns_query("v6.example.test")), 0)
        payload += dns_query("v6.example.test")
        header = struct.pack(">IHBB", 0x60000000, len(payload), 17, 64)
        header += ipaddress.IPv6Address(src).packed + ipaddress.IPv6Address(dst).packed
        p = self.parse_one(ethernet(GATEWAY_MAC, CLIENT_MAC, 0x86DD, header + payload))
        self.assertEqual((p.ip_version, p.src_ip, p.dns_query), (6, src, "v6.example.test"))

    def test_unknown_ethertype(self):
        p = self.parse_one(ethernet(GATEWAY_MAC, CLIENT_MAC, 0x88CC, b"\x00" * 20))
        self.assertEqual(p.protocol, "ETH-0x88cc")

    def test_big_endian_microsecond(self):
        frame = frame_ipv4(1, icmp_echo(), dst=GATEWAY)
        result = parse_pcap_bytes(write_pcap_bytes([(100.25, frame)], endian="big"))
        self.assertEqual(result.endian, "big")
        self.assertAlmostEqual(result.packets[0].timestamp, 100.25, places=5)

    def test_nanosecond_resolution(self):
        frame = frame_ipv4(1, icmp_echo(), dst=GATEWAY)
        result = parse_pcap_bytes(write_pcap_bytes([(100.123456789, frame)],
                                                   resolution="nanosecond"))
        self.assertEqual(result.timestamp_resolution, "nanosecond")
        self.assertAlmostEqual(result.packets[0].timestamp, 100.123456789, places=6)

    def test_bad_magic_rejected(self):
        with self.assertRaises(PcapError):
            parse_pcap_bytes(b"NOPE" + b"\x00" * 40)

    def test_too_small_rejected(self):
        with self.assertRaises(PcapError):
            parse_pcap_bytes(b"\xd4\xc3")

    def test_unsupported_linktype_rejected(self):
        data = bytearray(write_pcap_bytes([]))
        data[20:24] = struct.pack("<I", 147)
        with self.assertRaises(PcapError):
            parse_pcap_bytes(bytes(data))

    def test_truncated_record_counted_not_crash(self):
        data = write_pcap_bytes([(1.0, frame_ipv4(1, icmp_echo(), dst=GATEWAY))])
        result = parse_pcap_bytes(data[:-5])
        self.assertEqual(result.truncated_records, 1)
        self.assertEqual(result.packets, [])

    def test_malformed_packet_skipped_others_kept(self):
        good = frame_ipv4(1, icmp_echo(), dst=GATEWAY)
        bad = b"\x00" * 5  # shorter than an Ethernet header
        result = parse_pcap_bytes(write_pcap_bytes([(1.0, bad), (2.0, good)]))
        self.assertEqual(result.skipped_malformed, 1)
        self.assertEqual(len(result.packets), 1)

    def test_truncated_ip_header_skipped(self):
        frame = ethernet(GATEWAY_MAC, CLIENT_MAC, 0x0800, b"\x45\x00\x00")
        result = parse_pcap_bytes(write_pcap_bytes([(1.0, frame)]))
        self.assertEqual(result.skipped_malformed, 1)

    def test_malformed_dns_does_not_crash(self):
        p = self.parse_one(frame_ipv4(17, udp(CLIENT, DNS_SERVER, 1, 53, b"\xff" * 30),
                                      dst=DNS_SERVER))
        self.assertEqual(p.protocol, "UDP")
        self.assertEqual(p.dns_query, "")

    def test_parse_packet_direct(self):
        rec = parse_packet(7, 5.0, frame_ipv4(1, icmp_echo(), dst=GATEWAY), 60)
        self.assertEqual((rec.number, rec.original_length), (7, 60))
        self.assertIn("ICMP", rec.summary)


if __name__ == "__main__":
    unittest.main()
