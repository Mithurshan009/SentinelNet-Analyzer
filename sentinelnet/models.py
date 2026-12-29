"""Data models for SentinelNet Analyzer (metadata only, never payloads)."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Optional


@dataclass
class PacketRecord:
    number: int
    timestamp: float
    captured_length: int
    original_length: int
    src_mac: str = ""
    dst_mac: str = ""
    ethertype: int = 0
    vlan_id: Optional[int] = None
    protocol: str = "OTHER"          # ARP / TCP / UDP / ICMP / ICMPv6 / OTHER
    application: str = ""            # DNS / HTTP / HTTPS-like / ""
    src_ip: str = ""
    dst_ip: str = ""
    ip_version: Optional[int] = None
    ttl: Optional[int] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    tcp_flags: str = ""              # e.g. "SYN", "SYN+ACK", "PSH+ACK"
    icmp_type: Optional[int] = None
    icmp_code: Optional[int] = None
    arp_operation: Optional[int] = None
    dns_query: str = ""
    dns_qtype: str = ""
    http_method: str = ""
    http_host: str = ""
    payload_length: int = 0          # length only; payload bytes are discarded
    summary: str = ""

    @property
    def display_protocol(self) -> str:
        return self.application or self.protocol

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["display_protocol"] = self.display_protocol
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PacketRecord":
        allowed = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in allowed})


@dataclass
class Alert:
    rule_id: str
    title: str
    severity: str                    # low / medium / high / critical
    src_ip: str = ""
    dst_ip: str = ""
    count: int = 1
    first_seen: float = 0.0
    last_seen: float = 0.0
    evidence: str = ""
    explanation: str = ""
    recommendation: str = ""
    packet_numbers: list[int] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Alert":
        allowed = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in allowed})


@dataclass
class ParseResult:
    packets: list[PacketRecord] = field(default_factory=list)
    total_records: int = 0
    skipped_malformed: int = 0
    truncated_records: int = 0
    linktype: int = 1
    endian: str = "little"
    timestamp_resolution: str = "microsecond"
