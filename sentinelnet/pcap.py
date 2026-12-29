"""Classic PCAP parsing, written from scratch with the standard library.

Supports little/big-endian files with microsecond or nanosecond timestamps,
Ethernet linktype (including 802.1Q VLAN tags), ARP, IPv4, basic IPv6, TCP,
UDP, ICMP/ICMPv6, DNS query metadata and cleartext-HTTP method/host metadata.

Privacy rule: payload bytes are inspected only long enough to extract the DNS
question name or the HTTP method and Host header. Payloads, URLs, headers and
credentials are never stored in a PacketRecord.
"""
from __future__ import annotations

import ipaddress
import struct
from pathlib import Path

from .models import PacketRecord, ParseResult

MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", "little", "microsecond"),
    b"\xa1\xb2\xc3\xd4": (">", "big", "microsecond"),
    b"\x4d\x3c\xb2\xa1": ("<", "little", "nanosecond"),
    b"\xa1\xb2\x3c\x4d": (">", "big", "nanosecond"),
}
PCAP_MAGICS = tuple(MAGICS)
MAX_PACKET_LENGTH = 16 * 1024 * 1024
DNS_QTYPES = {1: "A", 2: "NS", 5: "CNAME", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS"}
HTTP_METHODS = {"GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "TRACE", "CONNECT"}
TCP_FLAG_BITS = [(0x01, "FIN"), (0x02, "SYN"), (0x04, "RST"), (0x08, "PSH"),
                 (0x10, "ACK"), (0x20, "URG"), (0x40, "ECE"), (0x80, "CWR")]


class PcapError(ValueError):
    """Raised when a file is not a supported classic PCAP capture."""


def _mac(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def _parse_dns(payload: bytes) -> tuple[str, str]:
    """Return (query name, qtype) from a DNS message, or ('', '')."""
    try:
        if len(payload) < 12:
            return "", ""
        qdcount = struct.unpack_from(">H", payload, 4)[0]
        if qdcount < 1:
            return "", ""
        labels: list[str] = []
        offset = 12
        for _ in range(64):  # bounded label walk
            if offset >= len(payload):
                return "", ""
            length = payload[offset]
            offset += 1
            if length == 0:
                break
            if length & 0xC0:  # compression pointer in a question: stop safely
                return "", ""
            if offset + length > len(payload):
                return "", ""
            labels.append(payload[offset:offset + length].decode("ascii", "replace"))
            offset += length
        else:
            return "", ""
        if offset + 4 > len(payload):
            return "", ""
        qtype = struct.unpack_from(">H", payload, offset)[0]
        name = ".".join(labels)[:253]
        return name, DNS_QTYPES.get(qtype, str(qtype))
    except (struct.error, IndexError):
        return "", ""


def _parse_http(payload: bytes) -> tuple[str, str]:
    """Return (method, host) only. Path, headers and body are discarded."""
    try:
        head = payload[:4096].split(b"\r\n\r\n", 1)[0]
        lines = head.split(b"\r\n")
        if not lines:
            return "", ""
        first = lines[0].decode("ascii", "ignore").split(" ")
        if len(first) < 3 or first[0] not in HTTP_METHODS or not first[2].startswith("HTTP/"):
            return "", ""
        host = ""
        for line in lines[1:40]:
            if line.lower().startswith(b"host:"):
                host = line[5:].strip().decode("ascii", "ignore")[:253]
                break
        return first[0], host
    except Exception:
        return "", ""


def _parse_transport(rec: PacketRecord, proto: int, payload: bytes) -> None:
    if proto == 6 and len(payload) >= 20:  # TCP
        rec.protocol = "TCP"
        rec.src_port, rec.dst_port = struct.unpack_from(">HH", payload, 0)
        header_len = (payload[12] >> 4) * 4
        if header_len < 20 or header_len > len(payload):
            header_len = min(20, len(payload))
        flags = payload[13]
        rec.tcp_flags = "+".join(name for bit, name in TCP_FLAG_BITS if flags & bit) or "NONE"
        body = payload[header_len:]
        rec.payload_length = len(body)
        if body and (rec.dst_port == 80 or rec.src_port == 80):
            method, host = _parse_http(body)
            if method:
                rec.application, rec.http_method, rec.http_host = "HTTP", method, host
        elif rec.dst_port == 443 or rec.src_port == 443:
            rec.application = "HTTPS"
    elif proto == 17 and len(payload) >= 8:  # UDP
        rec.protocol = "UDP"
        rec.src_port, rec.dst_port, udp_len = struct.unpack_from(">HHH", payload, 0)
        body = payload[8:udp_len] if 8 <= udp_len <= len(payload) else payload[8:]
        rec.payload_length = len(body)
        if body and (rec.dst_port == 53 or rec.src_port == 53):
            name, qtype = _parse_dns(body)
            if name:
                rec.application, rec.dns_query, rec.dns_qtype = "DNS", name, qtype
    elif proto in (1, 58) and len(payload) >= 2:  # ICMP / ICMPv6
        rec.protocol = "ICMP" if proto == 1 else "ICMPv6"
        rec.icmp_type, rec.icmp_code = payload[0], payload[1]
        rec.payload_length = max(0, len(payload) - 8)
    else:
        rec.protocol = {6: "TCP", 17: "UDP", 1: "ICMP", 58: "ICMPv6"}.get(proto, f"IP-{proto}")
        rec.payload_length = len(payload)


def _parse_ipv4(rec: PacketRecord, data: bytes) -> None:
    if len(data) < 20:
        raise ValueError("short IPv4 header")
    header_len = (data[0] & 0x0F) * 4
    if header_len < 20 or header_len > len(data):
        raise ValueError("bad IPv4 header length")
    total_length = struct.unpack_from(">H", data, 2)[0]
    rec.ip_version = 4
    rec.ttl = data[8]
    rec.src_ip = str(ipaddress.IPv4Address(data[12:16]))
    rec.dst_ip = str(ipaddress.IPv4Address(data[16:20]))
    end = total_length if 0 < total_length <= len(data) else len(data)
    _parse_transport(rec, data[9], data[header_len:end])


def _parse_ipv6(rec: PacketRecord, data: bytes) -> None:
    if len(data) < 40:
        raise ValueError("short IPv6 header")
    payload_length = struct.unpack_from(">H", data, 4)[0]
    rec.ip_version = 6
    rec.ttl = data[7]
    rec.src_ip = str(ipaddress.IPv6Address(data[8:24]))
    rec.dst_ip = str(ipaddress.IPv6Address(data[24:40]))
    end = 40 + payload_length if payload_length and 40 + payload_length <= len(data) else len(data)
    # Basic support: no extension-header walk; next-header is the transport.
    _parse_transport(rec, data[6], data[40:end])


def _parse_arp(rec: PacketRecord, data: bytes) -> None:
    if len(data) < 28:
        raise ValueError("short ARP packet")
    rec.protocol = "ARP"
    rec.arp_operation = struct.unpack_from(">H", data, 6)[0]
    rec.src_ip = str(ipaddress.IPv4Address(data[14:18]))
    rec.dst_ip = str(ipaddress.IPv4Address(data[24:28]))


def _summary(rec: PacketRecord) -> str:
    if rec.application == "DNS":
        return f"DNS {rec.dns_qtype} query {rec.dns_query}"
    if rec.application == "HTTP":
        return f"HTTP {rec.http_method} host={rec.http_host or '-'}"
    if rec.protocol == "ARP":
        kind = {1: "who-has", 2: "is-at"}.get(rec.arp_operation or 0, "op")
        return f"ARP {kind} {rec.src_ip} -> {rec.dst_ip}"
    if rec.protocol in ("TCP", "UDP"):
        extra = f" [{rec.tcp_flags}]" if rec.tcp_flags else ""
        return f"{rec.display_protocol} {rec.src_ip}:{rec.src_port} -> {rec.dst_ip}:{rec.dst_port}{extra}"
    if rec.protocol.startswith("ICMP"):
        return f"{rec.protocol} type={rec.icmp_type} code={rec.icmp_code} {rec.src_ip} -> {rec.dst_ip}"
    return f"{rec.display_protocol} {rec.src_ip or rec.src_mac} -> {rec.dst_ip or rec.dst_mac}"


def parse_packet(number: int, timestamp: float, frame: bytes, original_length: int) -> PacketRecord:
    if len(frame) < 14:
        raise ValueError("short Ethernet frame")
    rec = PacketRecord(number=number, timestamp=timestamp,
                       captured_length=len(frame), original_length=original_length)
    rec.dst_mac, rec.src_mac = _mac(frame[0:6]), _mac(frame[6:12])
    rec.ethertype = struct.unpack_from(">H", frame, 12)[0]
    offset = 14
    if rec.ethertype == 0x8100:  # 802.1Q VLAN
        if len(frame) < 18:
            raise ValueError("short VLAN frame")
        rec.vlan_id = struct.unpack_from(">H", frame, 14)[0] & 0x0FFF
        rec.ethertype = struct.unpack_from(">H", frame, 16)[0]
        offset = 18
    payload = frame[offset:]
    if rec.ethertype == 0x0800:
        _parse_ipv4(rec, payload)
    elif rec.ethertype == 0x86DD:
        _parse_ipv6(rec, payload)
    elif rec.ethertype == 0x0806:
        _parse_arp(rec, payload)
    else:
        rec.protocol = f"ETH-0x{rec.ethertype:04x}"
        rec.payload_length = len(payload)
    rec.summary = _summary(rec)
    return rec


def parse_pcap_bytes(data: bytes) -> ParseResult:
    """Parse classic PCAP bytes. Malformed packets are counted, never fatal."""
    if len(data) < 24:
        raise PcapError("File is too small to be a PCAP capture.")
    magic = data[:4]
    if magic not in MAGICS:
        raise PcapError("Not a classic PCAP file (bad magic bytes). PCAPNG is not supported yet.")
    endian_char, endian, resolution = MAGICS[magic]
    try:
        _maj, _min, _tz, _sig, _snap, linktype = struct.unpack_from(endian_char + "HHIIII", data, 4)
    except struct.error as exc:
        raise PcapError("Truncated PCAP global header.") from exc
    if linktype != 1:
        raise PcapError(f"Unsupported linktype {linktype}; only Ethernet (1) is supported.")
    result = ParseResult(linktype=linktype, endian=endian, timestamp_resolution=resolution)
    divisor = 1_000_000_000 if resolution == "nanosecond" else 1_000_000
    offset, number = 24, 0
    while offset + 16 <= len(data):
        ts_sec, ts_frac, incl_len, orig_len = struct.unpack_from(endian_char + "IIII", data, offset)
        offset += 16
        result.total_records += 1
        if incl_len > MAX_PACKET_LENGTH:
            result.skipped_malformed += 1
            break
        if offset + incl_len > len(data):
            result.truncated_records += 1
            break
        frame = data[offset:offset + incl_len]
        offset += incl_len
        number += 1
        try:
            result.packets.append(parse_packet(number, ts_sec + ts_frac / divisor, frame, orig_len))
        except Exception:
            result.skipped_malformed += 1
    if 0 < len(data) - offset < 16:
        result.truncated_records += 1
    return result


def parse_pcap_file(path: str | Path) -> ParseResult:
    return parse_pcap_bytes(Path(path).read_bytes())


def write_pcap_bytes(frames: list[tuple[float, bytes]], endian: str = "little",
                     resolution: str = "microsecond") -> bytes:
    """Serialize (timestamp, ethernet-frame) pairs as classic PCAP bytes."""
    if endian == "little":
        magic = b"\x4d\x3c\xb2\xa1" if resolution == "nanosecond" else b"\xd4\xc3\xb2\xa1"
        char = "<"
    else:
        magic = b"\xa1\xb2\x3c\x4d" if resolution == "nanosecond" else b"\xa1\xb2\xc3\xd4"
        char = ">"
    out = bytearray(magic)
    out += struct.pack(char + "HHIIII", 2, 4, 0, 0, 65535, 1)
    scale = 1_000_000_000 if resolution == "nanosecond" else 1_000_000
    for timestamp, frame in frames:
        sec = int(timestamp)
        frac = int(round((timestamp - sec) * scale))
        if frac >= scale:
            sec, frac = sec + 1, frac - scale
        out += struct.pack(char + "IIII", sec, frac, len(frame), len(frame))
        out += frame
    return bytes(out)
