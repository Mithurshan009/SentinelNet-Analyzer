"""Synthetic demo traffic generator.

Builds a clearly-labelled, fully synthetic PCAP in memory: ordinary traffic
plus one example of each pattern the alert rules detect. No real network, host
or credential is involved; documentation IP ranges (RFC 5737) and example.test
names are used throughout.
"""
from __future__ import annotations

import ipaddress
import struct
from pathlib import Path

from .pcap import write_pcap_bytes

CLIENT_MAC = bytes.fromhex("020000000010")
GATEWAY_MAC = bytes.fromhex("020000000001")
SERVER_MAC = bytes.fromhex("020000000020")
CLIENT = "192.168.1.50"
GATEWAY = "192.168.1.1"
DNS_SERVER = "192.168.1.53"
WEB = "203.0.113.80"        # TEST-NET-3 documentation range
SCAN_TARGET = "198.51.100.25"  # TEST-NET-2 documentation range
BASE_TIME = 1_700_000_000.0


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f">{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ethernet(dst: bytes, src: bytes, ethertype: int, payload: bytes, vlan: int | None = None) -> bytes:
    if vlan is not None:
        return dst + src + struct.pack(">HHH", 0x8100, vlan & 0x0FFF, ethertype) + payload
    return dst + src + struct.pack(">H", ethertype) + payload


def ipv4(src: str, dst: str, proto: int, payload: bytes, ident: int = 1, ttl: int = 64) -> bytes:
    total = 20 + len(payload)
    header = struct.pack(">BBHHHBBH", 0x45, 0, total, ident, 0x4000, ttl, proto, 0)
    header += ipaddress.IPv4Address(src).packed + ipaddress.IPv4Address(dst).packed
    header = header[:10] + struct.pack(">H", checksum(header)) + header[12:]
    return header + payload


def _pseudo(src: str, dst: str, proto: int, length: int) -> bytes:
    return (ipaddress.IPv4Address(src).packed + ipaddress.IPv4Address(dst).packed
            + struct.pack(">BBH", 0, proto, length))


def tcp(src_ip: str, dst_ip: str, sport: int, dport: int, flags: int,
        payload: bytes = b"", seq: int = 1000) -> bytes:
    header = struct.pack(">HHIIBBHHH", sport, dport, seq, 0, 5 << 4, flags, 64240, 0, 0)
    check = checksum(_pseudo(src_ip, dst_ip, 6, len(header) + len(payload)) + header + payload)
    header = header[:16] + struct.pack(">H", check) + header[18:]
    return header + payload


def udp(src_ip: str, dst_ip: str, sport: int, dport: int, payload: bytes) -> bytes:
    header = struct.pack(">HHHH", sport, dport, 8 + len(payload), 0)
    check = checksum(_pseudo(src_ip, dst_ip, 17, len(header) + len(payload)) + header + payload)
    header = header[:6] + struct.pack(">H", check or 0xFFFF)
    return header + payload


def icmp_echo(payload: bytes = b"synthetic-demo", reply: bool = False) -> bytes:
    body = struct.pack(">BBHHH", 0 if reply else 8, 0, 0, 0x1234, 1) + payload
    return body[:2] + struct.pack(">H", checksum(body)) + body[4:]


def dns_query(name: str, qtype: int = 1) -> bytes:
    question = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    return struct.pack(">HHHHHH", 0x4242, 0x0100, 1, 0, 0, 0) + question + struct.pack(">HH", qtype, 1)


def arp(src_ip: str, dst_ip: str, operation: int = 1) -> bytes:
    return (struct.pack(">HHBBH", 1, 0x0800, 6, 4, operation) + CLIENT_MAC
            + ipaddress.IPv4Address(src_ip).packed + GATEWAY_MAC
            + ipaddress.IPv4Address(dst_ip).packed)


SYN, ACK, PSH, FIN = 0x02, 0x10, 0x08, 0x01


def build_demo_frames() -> list[tuple[float, bytes]]:
    """Return (timestamp, frame) pairs for the synthetic demo capture."""
    frames: list[tuple[float, bytes]] = []
    t = BASE_TIME

    def add(frame: bytes, step: float = 0.05) -> None:
        nonlocal t
        frames.append((t, frame))
        t += step

    # --- Ordinary traffic -------------------------------------------------
    add(ethernet(GATEWAY_MAC, CLIENT_MAC, 0x0806, arp(CLIENT, GATEWAY)))
    add(ethernet(CLIENT_MAC, GATEWAY_MAC, 0x0806, arp(GATEWAY, CLIENT, operation=2)))
    add(ethernet(GATEWAY_MAC, CLIENT_MAC, 0x0800,
                 ipv4(CLIENT, DNS_SERVER, 17, udp(CLIENT, DNS_SERVER, 53000, 53,
                                                  dns_query("www.example.test")))))
    add(ethernet(GATEWAY_MAC, CLIENT_MAC, 0x0800,
                 ipv4(CLIENT, WEB, 6, tcp(CLIENT, WEB, 51000, 443, SYN))))
    add(ethernet(CLIENT_MAC, SERVER_MAC, 0x0800,
                 ipv4(WEB, CLIENT, 6, tcp(WEB, CLIENT, 443, 51000, SYN | ACK))))
    add(ethernet(GATEWAY_MAC, CLIENT_MAC, 0x0800,
                 ipv4(CLIENT, WEB, 6, tcp(CLIENT, WEB, 51000, 443, PSH | ACK,
                                          b"\x16\x03\x01synthetic-tls-like-bytes"))))
    # One VLAN-tagged ordinary packet.
    add(ethernet(GATEWAY_MAC, CLIENT_MAC, 0x0800,
                 ipv4(CLIENT, DNS_SERVER, 17, udp(CLIENT, DNS_SERVER, 53001, 53,
                                                  dns_query("mail.example.test", 15))),
                 vlan=10))
    for _ in range(3):  # a few normal pings
        add(ethernet(GATEWAY_MAC, CLIENT_MAC, 0x0800,
                     ipv4(CLIENT, GATEWAY, 1, icmp_echo())))

    # --- Pattern 1: cleartext HTTP ---------------------------------------
    http = (b"GET /demo-page HTTP/1.1\r\nHost: demo.example.test\r\n"
            b"User-Agent: SentinelNet-Synthetic-Demo\r\n\r\n")
    add(ethernet(GATEWAY_MAC, CLIENT_MAC, 0x0800,
                 ipv4(CLIENT, WEB, 6, tcp(CLIENT, WEB, 51001, 80, SYN))))
    add(ethernet(GATEWAY_MAC, CLIENT_MAC, 0x0800,
                 ipv4(CLIENT, WEB, 6, tcp(CLIENT, WEB, 51001, 80, PSH | ACK, http))))

    # --- Pattern 2: TCP port scan (15 distinct ports, SYN only) ----------
    for i, port in enumerate([21, 22, 23, 25, 53, 80, 110, 135, 139, 143,
                              443, 445, 993, 3306, 3389]):
        add(ethernet(GATEWAY_MAC, CLIENT_MAC, 0x0800,
                     ipv4(CLIENT, SCAN_TARGET, 6,
                          tcp(CLIENT, SCAN_TARGET, 40000 + i, port, SYN))), step=0.01)

    # --- Pattern 3: long-subdomain DNS (tunneling heuristic) -------------
    long_label = "aGVsbG8td29ybGQtdGhpcy1pcy1zeW50aGV0aWM"  # harmless demo text
    add(ethernet(GATEWAY_MAC, CLIENT_MAC, 0x0800,
                 ipv4(CLIENT, DNS_SERVER, 17,
                      udp(CLIENT, DNS_SERVER, 53002, 53,
                          dns_query(f"{long_label}.tunnel.example.test", 16)))))

    # --- Pattern 4: ICMP burst -------------------------------------------
    for _ in range(25):
        add(ethernet(GATEWAY_MAC, CLIENT_MAC, 0x0800,
                     ipv4(CLIENT, SCAN_TARGET, 1, icmp_echo(b"burst"))), step=0.01)

    # --- Pattern 5: suspicious uncommon port -----------------------------
    add(ethernet(GATEWAY_MAC, CLIENT_MAC, 0x0800,
                 ipv4(CLIENT, SCAN_TARGET, 6, tcp(CLIENT, SCAN_TARGET, 41000, 4444, SYN))))

    # --- Pattern 6: unusually large packet -------------------------------
    add(ethernet(GATEWAY_MAC, CLIENT_MAC, 0x0800,
                 ipv4(CLIENT, WEB, 17, udp(CLIENT, WEB, 52000, 9999, b"D" * 3000))))
    return frames


def generate_demo_pcap(path: str | Path | None = None) -> bytes:
    """Return synthetic demo PCAP bytes, optionally also writing them to path."""
    data = write_pcap_bytes(build_demo_frames())
    if path is not None:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    return data
