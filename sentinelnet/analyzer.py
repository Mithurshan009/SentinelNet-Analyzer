"""Statistics, filtering and heuristic security alerts over packet metadata.

Every alert is a heuristic for a human to review, not proof of an attack.
Thresholds are module constants so they are easy to explain and tune.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any, Optional

from .models import Alert, PacketRecord, ParseResult

PORT_SCAN_DISTINCT_PORTS = 10
ICMP_BURST_COUNT = 20
DNS_LONG_LABEL = 30
DNS_LONG_NAME = 80
LARGE_PACKET_BYTES = 1518
SUSPICIOUS_PORTS = {4444: "common reverse-shell / Metasploit default",
                    1337: "leet / backdoor-associated",
                    31337: "Back Orifice era backdoor port",
                    6667: "IRC, historically abused by botnets",
                    5555: "Android Debug Bridge / backdoor-associated",
                    12345: "NetBus era backdoor port",
                    9001: "Tor / proxy-associated"}


def filter_packets(packets: list[PacketRecord], protocol: str | None = None,
                   ip: str | None = None, port: int | None = None) -> list[PacketRecord]:
    out = packets
    if protocol:
        wanted = protocol.upper()
        out = [p for p in out if wanted in (p.protocol.upper(), p.display_protocol.upper())]
    if ip:
        out = [p for p in out if ip in (p.src_ip, p.dst_ip)]
    if port is not None:
        out = [p for p in out if port in (p.src_port, p.dst_port)]
    return out


def _alert(rule_id: str, title: str, severity: str, packets: list[PacketRecord],
           evidence: str, explanation: str, recommendation: str) -> Alert:
    return Alert(rule_id=rule_id, title=title, severity=severity,
                 src_ip=packets[0].src_ip, dst_ip=packets[0].dst_ip,
                 count=len(packets),
                 first_seen=min(p.timestamp for p in packets),
                 last_seen=max(p.timestamp for p in packets),
                 evidence=evidence, explanation=explanation,
                 recommendation=recommendation,
                 packet_numbers=[p.number for p in packets[:100]])


def detect_alerts(packets: list[PacketRecord]) -> list[Alert]:
    alerts: list[Alert] = []

    # 1. TCP port scan: many distinct destination ports, SYN without ACK.
    by_pair: dict[tuple[str, str], list[PacketRecord]] = defaultdict(list)
    for p in packets:
        if p.protocol == "TCP" and "SYN" in p.tcp_flags and "ACK" not in p.tcp_flags:
            by_pair[(p.src_ip, p.dst_ip)].append(p)
    for (src, dst), group in by_pair.items():
        ports = sorted({p.dst_port for p in group if p.dst_port is not None})
        if len(ports) >= PORT_SCAN_DISTINCT_PORTS:
            alerts.append(_alert(
                "port-scan", "Possible TCP port scan", "high", group,
                f"{src} sent SYN packets to {len(ports)} distinct ports on {dst}: "
                + ", ".join(str(x) for x in ports[:20]),
                "One host probing many ports on another host is the classic "
                "reconnaissance pattern used before choosing a service to attack. "
                "Legitimate causes include vulnerability scanners you authorized.",
                "Confirm whether this scan was authorized. If not, identify the "
                "source host, check the target's exposed services, and review "
                "firewall rules."))

    # 2. Cleartext HTTP.
    http_groups: dict[tuple[str, str, str], list[PacketRecord]] = defaultdict(list)
    for p in packets:
        if p.application == "HTTP":
            http_groups[(p.src_ip, p.dst_ip, p.http_host)].append(p)
    for (src, dst, host), group in http_groups.items():
        methods = ", ".join(sorted({p.http_method for p in group}))
        alerts.append(_alert(
            "cleartext-http", "Cleartext HTTP traffic", "medium", group,
            f"{src} used HTTP ({methods}) to {host or dst}; contents travel unencrypted.",
            "HTTP sends requests and responses in plain text, so anyone on the "
            "path can read or modify them. SentinelNet records only the method "
            "and host, never the page, headers or any credentials.",
            "Prefer HTTPS everywhere. If this is your service, enable TLS and "
            "redirect HTTP to HTTPS; if it is a client, check why it fell back "
            "to cleartext."))

    # 3. Long-subdomain DNS (possible tunneling heuristic), grouped by
    # source + registrable-ish suffix (last two labels) so a burst of
    # similar queries is one alert, not alert fatigue.
    dns_groups: dict[tuple[str, str], list[PacketRecord]] = defaultdict(list)
    for p in packets:
        if p.application != "DNS" or not p.dns_query:
            continue
        labels = [x for x in p.dns_query.rstrip(".").split(".") if x]
        longest = max((len(x) for x in labels), default=0)
        if longest >= DNS_LONG_LABEL or len(p.dns_query) >= DNS_LONG_NAME:
            suffix = ".".join(labels[-2:]) if len(labels) >= 2 else p.dns_query.rstrip(".")
            dns_groups[(p.src_ip, suffix)].append(p)
    for (src, suffix), group in dns_groups.items():
        example = max(group, key=lambda p: len(p.dns_query))
        labels = [x for x in example.dns_query.rstrip(".").split(".") if x]
        longest = max((len(x) for x in labels), default=0)
        shown = example.dns_query
        if len(shown) > 120:
            shown = shown[:117] + "..."
        qtypes = ", ".join(sorted({p.dns_qtype for p in group if p.dns_qtype}))
        alerts.append(_alert(
            "dns-long-subdomain", "Unusually long DNS names (possible tunneling)",
            "medium", group,
            f"{len(group)} long DNS quer{'y' if len(group) == 1 else 'ies'}"
            f"{f' ({qtypes})' if qtypes else ''} from {src} under '{suffix}'; "
            f"longest example '{shown}' has a {longest}-character label "
            f"(total {len(example.dns_query)} characters).",
            "Encoding data into long DNS subdomains is a known way to smuggle "
            "data past firewalls (DNS tunneling). Some CDNs and security "
            "products also use long names legitimately, so this is a lead, "
            "not a verdict. Repeated queries to the same suffix are grouped "
            "into this single alert; the count shows how many were seen.",
            "Check which process made the queries and whether the domain is "
            "expected. Consider DNS logging/filtering on your own network."))

    # 4. ICMP burst.
    icmp_by_src: dict[str, list[PacketRecord]] = defaultdict(list)
    for p in packets:
        if p.protocol.startswith("ICMP") and p.icmp_type in (8, 128):
            icmp_by_src[p.src_ip].append(p)
    for src, group in icmp_by_src.items():
        if len(group) >= ICMP_BURST_COUNT:
            span = max(p.timestamp for p in group) - min(p.timestamp for p in group)
            alerts.append(_alert(
                "icmp-burst", "ICMP echo burst", "medium", group,
                f"{src} sent {len(group)} ICMP echo requests in {span:.1f} seconds.",
                "A burst of pings can be host discovery, a misconfigured monitor, "
                "or part of a flood. A few pings are normal; a rapid burst is "
                "worth a look.",
                "Identify the sending process/host and confirm the pings were "
                "expected. Rate-limit ICMP at your firewall if appropriate."))

    # 5. Suspicious uncommon ports.
    port_groups: dict[tuple[str, str, int], list[PacketRecord]] = defaultdict(list)
    for p in packets:
        if p.dst_port in SUSPICIOUS_PORTS:
            port_groups[(p.src_ip, p.dst_ip, p.dst_port)].append(p)
    for (src, dst, port), group in port_groups.items():
        alerts.append(_alert(
            "suspicious-port", f"Connection to suspicious port {port}", "high", group,
            f"{src} contacted {dst}:{port} ({SUSPICIOUS_PORTS[port]}).",
            "This port is uncommon for legitimate services and is associated "
            "with remote-access tools and malware. It can still have an "
            "innocent explanation, such as a lab exercise.",
            "Identify the application using this port on both hosts. If it is "
            "not expected, isolate the host and investigate before reconnecting."))

    # 6. Unusually large packets, grouped by flow. Live Wi-Fi captures
    # routinely show >1518-byte frames because TSO/GRO offload presents
    # merged segments to the capture point; one alert per packet would
    # drown every other alert, so each flow gets a single grouped alert.
    large_groups: dict[tuple[str, str, str], list[PacketRecord]] = defaultdict(list)
    for p in packets:
        if p.original_length > LARGE_PACKET_BYTES:
            large_groups[(p.src_ip, p.dst_ip, p.display_protocol)].append(p)
    for (src, dst, protocol), group in large_groups.items():
        max_size = max(p.original_length for p in group)
        total_bytes = sum(p.original_length for p in group)
        alerts.append(_alert(
            "large-packet", "Unusually large packets", "low", group,
            f"{len(group)} packet{'s' if len(group) != 1 else ''} above the "
            f"standard 1518-byte Ethernet frame on {protocol} {src} -> {dst}; "
            f"largest {max_size} bytes, {total_bytes} bytes total "
            f"(first seen as packet #{group[0].number}).",
            "Oversized frames can indicate jumbo-frame configuration, "
            "tunneling/encapsulation, or — very commonly in live Wi-Fi "
            "captures — TCP segmentation / generic receive offload (TSO/GRO) "
            "presenting merged segments to the capture point. Usually benign, "
            "but worth noting. Packets on the same flow are grouped into this "
            "single alert; the count shows how many were seen.",
            "Check MTU/jumbo-frame settings on the hosts and whether the "
            "capture point uses TCP segmentation offload."))

    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    return sorted(alerts, key=lambda a: (order.get(a.severity, 4), a.first_seen))


@dataclass
class Analysis:
    source_name: str
    packets: list[PacketRecord]
    alerts: list[Alert]
    parse: ParseResult
    filters: dict[str, Any] = field(default_factory=dict)

    def statistics(self) -> dict[str, Any]:
        packets = self.packets
        total_bytes = sum(p.original_length for p in packets)
        duration = (max(p.timestamp for p in packets) - min(p.timestamp for p in packets)) if packets else 0.0
        protocols = Counter(p.display_protocol for p in packets)
        talkers: Counter[str] = Counter()
        talker_bytes: Counter[str] = Counter()
        flows: dict[tuple, dict[str, Any]] = {}
        for p in packets:
            for ip in (p.src_ip, p.dst_ip):
                if ip:
                    talkers[ip] += 1
                    talker_bytes[ip] += p.original_length
            if p.src_ip and p.dst_ip:
                a = (p.src_ip, p.src_port or 0)
                b = (p.dst_ip, p.dst_port or 0)
                key = (p.protocol, min(a, b), max(a, b))
                flow = flows.setdefault(key, {"protocol": p.protocol,
                                              "endpoint_a": f"{key[1][0]}:{key[1][1]}",
                                              "endpoint_b": f"{key[2][0]}:{key[2][1]}",
                                              "packets": 0, "bytes": 0})
                flow["packets"] += 1
                flow["bytes"] += p.original_length
        timeline: list[dict[str, Any]] = []
        if packets:
            start, buckets = min(p.timestamp for p in packets), 20
            width = max(duration / buckets, 0.001)
            counts = [0] * buckets
            for p in packets:
                idx = min(buckets - 1, int((p.timestamp - start) / width))
                counts[idx] += 1
            timeline = [{"bucket": i, "start_offset_seconds": round(i * width, 3),
                         "packets": counts[i]} for i in range(buckets)]
        severity = Counter(a.severity for a in self.alerts)
        return {
            "source_name": self.source_name,
            "packet_count": len(packets),
            "total_bytes": total_bytes,
            "duration_seconds": round(duration, 3),
            "average_packet_bytes": round(total_bytes / len(packets), 1) if packets else 0,
            "protocols": dict(protocols.most_common()),
            "top_talkers": [{"ip": ip, "packets": n, "bytes": talker_bytes[ip]}
                            for ip, n in talkers.most_common(10)],
            "conversations": sorted(flows.values(), key=lambda f: -f["packets"])[:20],
            "timeline": timeline,
            "alert_count": len(self.alerts),
            "alerts_by_severity": dict(severity),
            "parse": {"total_records": self.parse.total_records,
                      "skipped_malformed": self.parse.skipped_malformed,
                      "truncated_records": self.parse.truncated_records,
                      "endian": self.parse.endian,
                      "timestamp_resolution": self.parse.timestamp_resolution},
            "filters": self.filters,
        }

    def to_dict(self, include_packets: bool = True) -> dict[str, Any]:
        data: dict[str, Any] = {"tool": "SentinelNet Analyzer",
                                "statistics": self.statistics(),
                                "alerts": [a.to_dict() for a in self.alerts]}
        if include_packets:
            data["packets"] = [p.to_dict() for p in self.packets]
        return data


def analyze(parse_result: ParseResult, source_name: str = "capture.pcap",
            protocol: str | None = None, ip: str | None = None,
            port: int | None = None) -> Analysis:
    """Analyze parsed packets; filters narrow the packet list, alerts use all."""
    selected = filter_packets(parse_result.packets, protocol, ip, port)
    return Analysis(source_name=source_name, packets=selected,
                    alerts=detect_alerts(parse_result.packets), parse=parse_result,
                    filters={"protocol": protocol, "ip": ip, "port": port})
