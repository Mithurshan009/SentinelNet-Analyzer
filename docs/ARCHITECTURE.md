# SentinelNet Analyzer — Architecture

Developer: Mithurshan Uthayakumar. Python 3.10+ standard library only.

## Design goals

1. **Understandable end to end.** Every layer is small, named clearly, and
   explainable in an interview. No framework magic.
2. **Zero dependencies.** It runs on a fresh Kali install with no pip installs,
   no root, and no network access.
3. **Privacy by construction.** Payload bytes never reach the data model, so
   they cannot leak into the database, reports, or dashboard.
4. **Fail soft on hostile input.** Captures can be crafted; the parser counts
   and skips malformed packets instead of crashing, and the dashboard treats
   every packet-derived string as untrusted.

## Data flow

```
PCAP bytes ──► pcap.parse_pcap_bytes ──► ParseResult(packets, counters)
                                            │
                          analyzer.analyze ─┤─ statistics (protocols, talkers,
                                            │   conversations, timeline)
                                            ├─ detect_alerts (6 rules)
                                            └─ filter_packets (protocol/IP/port)
                                            │
              ┌─────────────────────────────┼──────────────────────────┐
        storage.Storage              exporters.*               dashboard
        (SQLite)                     (JSON/CSV/HTML)           (127.0.0.1 UI+API)
```

## Modules

### `sentinelnet/models.py`
`PacketRecord` (metadata only — note `payload_length`, never payload bytes),
`Alert` (rule, severity, evidence, explanation, recommendation), and
`ParseResult` (packets plus malformed/truncated counters). Plain dataclasses
with `to_dict`/`from_dict` for JSON and SQLite round-trips.

### `sentinelnet/pcap.py`
Classic PCAP parsing from scratch:
- Magic-byte detection for the four variants (little/big endian ×
  micro/nanosecond), linktype check (Ethernet only).
- Per-record bounds checks: oversized `incl_len` and truncated final records
  are counted, not trusted.
- Ethernet → optional 802.1Q VLAN → ARP / IPv4 / IPv6 → TCP / UDP / ICMP.
- DNS question parsing with a bounded label walk (compression pointers in a
  question are rejected safely).
- HTTP detection reads only the request line's method and the `Host:` header;
  path, other headers, and body are discarded immediately.
- `write_pcap_bytes` serializes frames back to PCAP (used by the generator
  and by tests for endianness/resolution round-trips).

### `sentinelnet/generator.py`
Builds Ethernet/IPv4/TCP/UDP/ICMP/ARP/DNS frames byte-by-byte with correct
IP/TCP/UDP/ICMP checksums, then writes them with `write_pcap_bytes`. The demo
contains ordinary traffic plus one instance of each alert pattern, using
RFC 5737 documentation IPs and `example.test` names. This doubles as living
documentation of the packet formats and as test fixture data.

### `sentinelnet/analyzer.py`
- `filter_packets` — protocol (transport or application), IP, port.
- `detect_alerts` — six threshold rules; thresholds are module constants
  (`PORT_SCAN_DISTINCT_PORTS = 10`, `ICMP_BURST_COUNT = 20`, …).
- `Analysis.statistics` — totals, protocol counts, top talkers (packets and
  bytes), bidirectional conversations, 20-bucket timeline, parse counters.
- Alerts always run over the full capture even when the packet list is
  filtered, so filtering the view never hides a finding.

### `sentinelnet/storage.py`
SQLite with three tables: `runs`, `packets`, `alerts`. Foreign keys cascade on
run deletion. There is deliberately **no payload column**. All queries are
parameterized.

### `sentinelnet/exporters.py`
JSON (full analysis), CSV (one row per packet, spreadsheet-friendly), and a
standalone HTML report with inline CSS and `html.escape` on every
capture-derived string.

### `sentinelnet/dashboard.py`
- `DashboardApp` holds the transport-independent logic (`load_demo`,
  `analyze_upload`, `live_*`, `export`) so it is unit-testable without HTTP.
  Live status/stop update the current analysis so exports work after capture;
  only the finished run is written to SQLite (not every 1.5 s refresh).
- Upload validation: base64 decode with `validate=True`, 10 MB decoded cap,
  PCAP magic-byte check before parsing.
- `ThreadingHTTPServer` bound to `127.0.0.1` only. Endpoints: `GET /`,
  `GET /api/health`, `POST /api/demo`, `POST /api/analyze`,
  `GET /api/interfaces`, `POST /api/live/start` (403 without the JSON boolean
  `authorized: true`), `GET /api/live/status`, `POST /api/live/stop`,
  `GET /api/export?format=json|csv|html`. The Live capture panel polls status
  every ~1.5 s while running and reuses the same XSS-safe `render()`.
- Security headers: CSP (`frame-ancestors 'none'`, `base-uri 'none'`),
  `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`,
  `Cache-Control: no-store`.
- The single-page UI is embedded HTML/CSS/JS with no external assets. All
  packet-derived values are inserted via `textContent`, never `innerHTML`,
  so a crafted DNS name cannot inject script (XSS).

### `sentinelnet/live.py`
`LiveCapture` owns at most one `dumpcap` subprocess:
- `list_interfaces()` reads `/sys/class/net` (fallback `socket.if_nameindex`),
  excludes tunnel/overlay prefixes (`tailscale`, `tun`, `tap`, `wg`, `zt`,
  `docker`, `veth`, …), and marks `lo` as loopback.
- `start(interface, authorized)` refuses unless `authorized is True`,
  validates the interface against the allow-list, refuses double-starts, and
  launches `dumpcap -i <iface> -p -F pcap -w data/live-capture.pcap -c 5000 -q`
  as an argument list (no shell). `-p` disables promiscuous mode; `-F pcap`
  is required because dumpcap defaults to PCAPNG, which the parser does not
  read. Fast-fail detection surfaces dumpcap's own error plus the
  wireshark-group hint.
- `status()` enforces the 300-second cap, parses the growing file with the
  metadata-only parser (partial final records are counted/truncated, never
  fatal), and returns the dashboard analysis shape plus a `live` block.
- `stop()` terminates dumpcap gracefully (SIGTERM, then kill fallback).
- A re-entrant lock guards start/stop/status; the process factory and clock
  are injectable so tests use a fake dumpcap — no real capture in tests.

### `sentinelnet/cli.py`
`argparse` CLI with four subcommands: `generate-demo`, `analyze`
(filters + `--export` + SQLite save), `live` (requires `--i-am-authorized`,
`--seconds` validated to 1–300), and `serve`. Friendly errors and exit
code 2 for missing/invalid files and refused live capture.

## Security decisions worth explaining

| Decision | Why |
|---|---|
| Live capture via dumpcap only | Privilege separation: tiny capability-scoped helper captures; the app never runs as root or opens raw sockets |
| Authorization gate + interface allow-list + no promiscuous mode + caps | Live mode cannot quietly become a sniffer for other people's traffic; tunnels excluded, 5,000 packets / 5 minutes max |
| Payloads discarded in parser | Privacy cannot be violated downstream by accident |
| Localhost bind only | Dashboard has no auth, so it must never be network-reachable |
| Magic-byte + size validation | Uploads are untrusted input |
| `textContent` rendering + CSP | Captured strings (DNS names, hosts) are attacker-controlled |
| Parameterized SQL | Filenames/summaries are untrusted input |
| Bounded DNS label walk | Prevents hangs/crashes on crafted packets |

## Known limitations

Classic PCAP + Ethernet only (no PCAPNG/radiotap), basic IPv6 (no extension
headers), no IP fragment or TCP stream reassembly, single-packet HTTP/DNS
heuristics, whole-capture alert thresholds. See README for the full list.
