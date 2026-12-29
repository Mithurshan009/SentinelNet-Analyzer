import unittest

from sentinelnet.analyzer import analyze, detect_alerts, filter_packets
from sentinelnet.generator import generate_demo_pcap
from sentinelnet.models import PacketRecord
from sentinelnet.pcap import parse_pcap_bytes


def pkt(number=1, **kw):
    base = dict(number=number, timestamp=float(number), captured_length=60,
                original_length=60, protocol="TCP", src_ip="192.168.1.50",
                dst_ip="203.0.113.80", src_port=50000, dst_port=443)
    base.update(kw)
    return PacketRecord(**base)


def rule_ids(packets):
    return [a.rule_id for a in detect_alerts(packets)]


class AlertRuleTests(unittest.TestCase):
    def test_port_scan_positive(self):
        packets = [pkt(i, dst_port=1000 + i, tcp_flags="SYN") for i in range(1, 13)]
        alerts = detect_alerts(packets)
        self.assertIn("port-scan", [a.rule_id for a in alerts])
        scan = next(a for a in alerts if a.rule_id == "port-scan")
        self.assertEqual(scan.severity, "high")
        self.assertTrue(scan.explanation and scan.recommendation)

    def test_port_scan_negative_few_ports(self):
        packets = [pkt(i, dst_port=1000 + i, tcp_flags="SYN") for i in range(1, 5)]
        self.assertNotIn("port-scan", rule_ids(packets))

    def test_port_scan_negative_syn_ack_replies(self):
        packets = [pkt(i, dst_port=1000 + i, tcp_flags="SYN+ACK") for i in range(1, 15)]
        self.assertNotIn("port-scan", rule_ids(packets))

    def test_cleartext_http_positive_and_negative(self):
        http = pkt(application="HTTP", http_method="GET", http_host="demo.example.test",
                   dst_port=80)
        self.assertIn("cleartext-http", rule_ids([http]))
        https = pkt(application="HTTPS", dst_port=443)
        self.assertNotIn("cleartext-http", rule_ids([https]))

    def test_dns_long_subdomain_positive_and_negative(self):
        long_dns = pkt(protocol="UDP", application="DNS", dst_port=53,
                       dns_query="a" * 40 + ".example.test", dns_qtype="TXT")
        self.assertIn("dns-long-subdomain", rule_ids([long_dns]))
        normal = pkt(protocol="UDP", application="DNS", dst_port=53,
                     dns_query="www.example.test", dns_qtype="A")
        self.assertNotIn("dns-long-subdomain", rule_ids([normal]))

    def test_icmp_burst_positive_and_negative(self):
        burst = [pkt(i, protocol="ICMP", icmp_type=8, src_port=None, dst_port=None)
                 for i in range(1, 26)]
        self.assertIn("icmp-burst", rule_ids(burst))
        few = burst[:3]
        self.assertNotIn("icmp-burst", rule_ids(few))

    def test_suspicious_port_positive_and_negative(self):
        self.assertIn("suspicious-port", rule_ids([pkt(dst_port=4444)]))
        self.assertNotIn("suspicious-port", rule_ids([pkt(dst_port=443)]))

    def test_large_packet_positive_and_negative(self):
        self.assertIn("large-packet", rule_ids([pkt(original_length=3000)]))
        self.assertNotIn("large-packet", rule_ids([pkt(original_length=1518)]))

    def test_large_packets_same_flow_grouped_into_one_alert(self):
        # Live Wi-Fi offload (TSO/GRO) makes oversized frames routine;
        # 50 of them on one flow must be ONE alert, not 50.
        packets = [pkt(i, original_length=2000 + i) for i in range(1, 51)]
        alerts = [a for a in detect_alerts(packets) if a.rule_id == "large-packet"]
        self.assertEqual(len(alerts), 1)
        alert = alerts[0]
        self.assertEqual(alert.severity, "low")
        self.assertEqual(alert.count, 50)
        self.assertIn("50 packets", alert.evidence)
        self.assertIn("largest 2050 bytes", alert.evidence)
        self.assertIn(f"{sum(2000 + i for i in range(1, 51))} bytes total",
                      alert.evidence)

    def test_large_packets_different_flows_separate_alerts(self):
        packets = [
            pkt(1, original_length=3000),
            pkt(2, original_length=3000, dst_ip="198.51.100.25"),
            pkt(3, original_length=3000, protocol="UDP", application="DNS",
                dst_port=53, dns_query="www.example.test", dns_qtype="A"),
        ]
        alerts = [a for a in detect_alerts(packets) if a.rule_id == "large-packet"]
        self.assertEqual(len(alerts), 3)
        self.assertTrue(all(a.count == 1 for a in alerts))

    def test_long_dns_same_suffix_grouped_into_one_alert(self):
        packets = [
            pkt(i, protocol="UDP", application="DNS", dst_port=53,
                dns_query="a" * (40 + i) + f".chunk{i}.example.test",
                dns_qtype="TXT")
            for i in range(1, 21)
        ]
        alerts = [a for a in detect_alerts(packets)
                  if a.rule_id == "dns-long-subdomain"]
        self.assertEqual(len(alerts), 1)
        alert = alerts[0]
        self.assertEqual(alert.count, 20)
        self.assertIn("20 long DNS queries", alert.evidence)
        self.assertIn("example.test", alert.evidence)
        # Longest example is the i=20 query (60-char label).
        self.assertIn("a" * 60, alert.evidence)

    def test_long_dns_different_suffix_or_source_separate_alerts(self):
        def long_dns(number, suffix, src="192.168.1.50"):
            return pkt(number, protocol="UDP", application="DNS", dst_port=53,
                       src_ip=src, dns_query="b" * 40 + "." + suffix,
                       dns_qtype="TXT")
        packets = [long_dns(1, "example.test"),
                   long_dns(2, "other.example.org"),
                   long_dns(3, "example.test", src="192.168.1.51")]
        alerts = [a for a in detect_alerts(packets)
                  if a.rule_id == "dns-long-subdomain"]
        self.assertEqual(len(alerts), 3)

    def test_long_dns_example_truncated_safely(self):
        query = "c" * 200 + ".example.test"
        packet = pkt(protocol="UDP", application="DNS", dst_port=53,
                     dns_query=query, dns_qtype="TXT")
        alert = next(a for a in detect_alerts([packet])
                     if a.rule_id == "dns-long-subdomain")
        self.assertNotIn(query, alert.evidence)
        self.assertIn("...", alert.evidence)
        self.assertIn(str(len(query)), alert.evidence)

    def test_every_alert_has_guidance(self):
        demo = analyze(parse_pcap_bytes(generate_demo_pcap()), "demo")
        self.assertGreaterEqual(len(demo.alerts), 6)
        for alert in demo.alerts:
            self.assertTrue(alert.severity in ("low", "medium", "high", "critical"))
            self.assertTrue(alert.evidence)
            self.assertTrue(alert.explanation)
            self.assertTrue(alert.recommendation)


class FilterAndStatsTests(unittest.TestCase):
    def setUp(self):
        self.packets = parse_pcap_bytes(generate_demo_pcap()).packets

    def test_filter_by_protocol(self):
        dns = filter_packets(self.packets, protocol="DNS")
        self.assertTrue(dns)
        self.assertTrue(all(p.application == "DNS" for p in dns))

    def test_filter_by_ip(self):
        selected = filter_packets(self.packets, ip="198.51.100.25")
        self.assertTrue(selected)
        self.assertTrue(all("198.51.100.25" in (p.src_ip, p.dst_ip) for p in selected))

    def test_filter_by_port(self):
        selected = filter_packets(self.packets, port=4444)
        self.assertEqual(len(selected), 1)

    def test_combined_filters(self):
        selected = filter_packets(self.packets, protocol="TCP", port=443)
        self.assertTrue(all(p.protocol == "TCP" and 443 in (p.src_port, p.dst_port)
                            for p in selected))

    def test_statistics_shape(self):
        analysis = analyze(parse_pcap_bytes(generate_demo_pcap()), "demo")
        stats = analysis.statistics()
        self.assertEqual(stats["packet_count"], len(self.packets))
        self.assertIn("TCP", stats["protocols"])
        self.assertTrue(stats["top_talkers"])
        self.assertTrue(stats["conversations"])
        self.assertEqual(len(stats["timeline"]), 20)
        self.assertEqual(sum(b["packets"] for b in stats["timeline"]),
                         stats["packet_count"])

    def test_demo_contains_all_six_patterns(self):
        analysis = analyze(parse_pcap_bytes(generate_demo_pcap()), "demo")
        self.assertEqual({a.rule_id for a in analysis.alerts},
                         {"port-scan", "cleartext-http", "dns-long-subdomain",
                          "icmp-burst", "suspicious-port", "large-packet"})

    def test_demo_exact_packet_and_alert_counts(self):
        # Grouping must not change the demo: 55 packets, exactly 6 alerts.
        analysis = analyze(parse_pcap_bytes(generate_demo_pcap()), "demo")
        self.assertEqual(analysis.statistics()["packet_count"], 55)
        self.assertEqual(len(analysis.alerts), 6)
        self.assertEqual(analysis.statistics()["alert_count"], 6)

    def test_empty_capture(self):
        from sentinelnet.models import ParseResult
        analysis = analyze(ParseResult(), "empty")
        self.assertEqual(analysis.statistics()["packet_count"], 0)
        self.assertEqual(analysis.alerts, [])


if __name__ == "__main__":
    unittest.main()
