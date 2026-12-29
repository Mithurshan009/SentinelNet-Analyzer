# SentinelNet Analyzer

**A network traffic analyzer for cybersecurity education and portfolio demonstration — offline PCAP analysis plus authorized live capture.**
Developed by **Mithurshan Uthayakumar**, cybersecurity student.

SentinelNet Analyzer reads classic PCAP files, parses Ethernet / VLAN / ARP /
IPv4 / IPv6 / TCP / UDP / ICMP / DNS / HTTP metadata **from scratch** (no
Scapy, no tshark, no pip installs — Python 3.10+ standard library only),
computes statistics, raises explainable heuristic security alerts, stores
results in SQLite, and presents everything in a localhost dashboard and
exportable reports.

> **Privacy by design:** packet payloads are never stored. The parser extracts
> only metadata (addresses, ports, flags, DNS question name, HTTP method and
> Host header) and discards everything else. There is no payload column in the
> database schema.

> **Authorized use only:** analyze and capture only on networks you own or
> have written permission to test. Live capture refuses to start until you
> explicitly confirm authorization. Never monitor networks without permission.

## Features

- **PCAP parser from scratch** — little/big-endian, micro/nanosecond
  timestamps, Ethernet + 802.1Q VLAN, ARP, IPv4, basic IPv6, TCP flags, UDP,
  ICMP/ICMPv6, DNS query name/type, HTTP method/host. Malformed or truncated
  packets are counted and skipped, never crash the run.
- **Synthetic demo generator** — builds a clearly-labelled invented capture
  (RFC 5737 documentation IPs, `example.test` names) containing normal traffic
  plus one example of every alert pattern. Perfect for demos and interviews:
  no real network needed.
- **Statistics** — packet/byte totals, protocol breakdown, top talkers,
  conversations (flows), and a 20-bucket timeline.
- **Six heuristic alert rules**, each with severity, evidence, a plain-English
  explanation, and a recommendation (see table below).
- **Filtering** by protocol, IP address, and port (CLI and dashboard).
- **SQLite storage** of runs, packet metadata, and alerts.
- **Dashboard** on `127.0.0.1` only: dark security-console UI, stat cards,
  protocol chart, severity-coloured alerts, filterable packet table, top
  talkers, one-click synthetic demo, PCAP upload (10 MB cap, magic-byte
  validation), JSON/CSV/HTML export. No external assets or CDNs; XSS-safe
  rendering; strict security headers.
- **Report export** — JSON, CSV, and a standalone HTML report.
- **Live capture (since v1.1.0)** — capture any interface of your own computer
  in real time (Wi-Fi `wlan0`, Ethernet, or loopback `lo`), showing its
  incoming + outgoing traffic, through Wireshark's `dumpcap` (no sudo/root,
  no promiscuous mode), with a hard cap of 5,000 packets / 5 minutes, an
  authorization confirmation gate, and the dashboard updating every
  ~1.5 seconds. The picker labels each interface by type (Wi-Fi / Ethernet /
  Loopback); tunnel interfaces (e.g. Tailscale) are excluded. See
  "Live capture" below.
- **77 automated tests** (unittest) covering parser, generator, alerts,
  filters, storage, export, dashboard API, live capture, and CLI.

## Architecture

```mermaid
flowchart LR
    PCAP[PCAP file or synthetic demo] --> PARSER[sentinelnet/pcap.py<br/>parser from scratch]
    PARSER --> MODEL[PacketRecord metadata<br/>payloads discarded]
    MODEL --> ANALYZER[sentinelnet/analyzer.py<br/>stats + flows + alerts]
    ANALYZER --> DB[(SQLite<br/>runs / packets / alerts)]
    ANALYZER --> EXPORT[JSON / CSV / HTML reports]
    ANALYZER --> DASH[Dashboard 127.0.0.1:8765<br/>http.server, no CDNs]
    GEN[sentinelnet/generator.py<br/>synthetic traffic] --> PCAP
    LIVE[sentinelnet/live.py<br/>dumpcap subprocess, no sudo] --> PCAP
    CLI[python -m sentinelnet] --> GEN
    CLI --> PARSER
    CLI --> DASH
    DASH --> LIVE
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for module-by-module detail.

## Quick start (Kali Linux or any Linux/macOS)

No installation and no dependencies. You only need Python 3.10+.

```bash
cd SentinelNet-Analyzer

# 1. Generate the synthetic demo capture
python3 -m sentinelnet generate-demo

# 2. Analyze it in the terminal
python3 -m sentinelnet analyze data/synthetic-demo.pcap

# 3. Or open the dashboard (localhost only)
python3 -m sentinelnet serve
# then visit http://127.0.0.1:8765/ and click "Load synthetic demo"
```

Or use the launchers: `./run.sh` (starts the dashboard in the terminal) or
`./launch.sh` (starts it if needed and opens your browser — this is what the
desktop icon uses, and clicking it repeatedly never starts a second copy).

## CLI usage

```bash
python3 -m sentinelnet --help

# Synthetic demo
python3 -m sentinelnet generate-demo --output data/synthetic-demo.pcap

# Analyze with filters and export
python3 -m sentinelnet analyze capture.pcap --protocol DNS
python3 -m sentinelnet analyze capture.pcap --ip 192.168.1.50 --port 443
python3 -m sentinelnet analyze capture.pcap --export html --output report.html
python3 -m sentinelnet analyze capture.pcap --export json
python3 -m sentinelnet analyze capture.pcap --export csv --no-db

# Dashboard
python3 -m sentinelnet serve --port 8765

# Live capture on your OWN interface (authorization flag required)
python3 -m sentinelnet live --interface lo --seconds 10 --i-am-authorized
python3 -m sentinelnet live --interface wlan0 --seconds 60 --i-am-authorized
```

Analysis runs are saved to `data/sentinelnet.db` unless `--no-db` is given.

## Dashboard usage

1. Run `python3 -m sentinelnet serve`.
2. Open <http://127.0.0.1:8765/>.
3. Click **Load synthetic demo**, **Upload PCAP** (classic `.pcap`, max 10 MB),
   or use the **Live capture** panel (below).
4. Read the stat cards, protocol chart, alerts, and top talkers.
5. Filter the packet table by protocol, IP, port, or summary text.
6. Export JSON, CSV, or the standalone HTML report.

## Live capture

Live capture watches packets on one of **your own** interfaces in real time,
so the numbers change as traffic flows — unlike the fixed synthetic demo.

**How it works, safely:**

- Capture is delegated to Wireshark's **`dumpcap`** helper. On Kali, dumpcap
  carries the `cap_net_admin,cap_net_raw` file capabilities and members of
  the **`wireshark` group** may run it — so SentinelNet captures **without
  sudo/root**, and the dashboard itself stays unprivileged. (If capture fails
  with a permission error, add your user to the `wireshark` group and log out
  and back in; the dashboard shows this hint.)
- **No promiscuous mode** (`dumpcap -p`): you capture your own machine's
  traffic plus broadcast/multicast, not other hosts' unicast traffic.
- **Authorization gate:** the dashboard checkbox ("I own this network or have
  permission to capture on it") or the CLI `--i-am-authorized` flag is
  required; without it, capture refuses to start (HTTP 403 / exit code 2).
- **Hard caps:** 5,000 packets and 5 minutes (300 s), whichever comes first.
- **Interface allow-list:** only interfaces present on the machine can be
  chosen, tunnel/overlay interfaces such as `tailscale0` are excluded, and
  loopback (`lo`) is offered first as the safest test target.
- The growing capture (`data/live-capture.pcap`, classic PCAP via
  `dumpcap -F pcap`) is parsed by the same metadata-only parser, so
  **payloads and credentials are never stored**; the dashboard refreshes the
  analysis about every 1.5 seconds while capture runs, and the finished run
  is saved to SQLite and can be exported like any other analysis.
- **HTTPS stays encrypted:** for TLS traffic you see metadata only —
  addresses, ports, timing, sizes — never page contents or passwords.

Dashboard: pick an interface, tick the authorization box, **Start live
capture**, watch packets/alerts update, **Stop**, then export a report.
Try `lo` first and generate some loopback traffic (e.g. `ping 127.0.0.1`)
to see the counters move.

The dashboard binds to `127.0.0.1` only — it is not reachable from your
network. There is no login because it never leaves your machine; do not
port-forward it.

## Alert rules

| Rule | Severity | Trigger (heuristic) |
|---|---|---|
| Possible TCP port scan | High | ≥10 distinct destination ports with SYN and no ACK, one source → one target |
| Connection to suspicious port | High | Destination port in {4444, 1337, 31337, 6667, 5555, 12345, 9001} |
| Cleartext HTTP traffic | Medium | HTTP method detected on port 80 |
| Unusually long DNS names | Medium | DNS label ≥30 chars or full name ≥80 chars (possible tunneling); grouped by source + domain suffix, one alert with a count |
| ICMP echo burst | Medium | ≥20 ICMP echo requests from one source |
| Unusually large packets | Low | Frame larger than 1518 bytes; grouped by flow (source → destination + protocol), one alert with count, largest size and total bytes |

Alerts are **leads for a human to review, not proof of an attack**. Every
alert explains why it fired and what to check next. Thresholds are named
constants at the top of `sentinelnet/analyzer.py`, so they are easy to tune
and easy to explain in an interview.

**Alert-fatigue fix (v1.1.1):** repeated findings are grouped instead of
flooding the dashboard. In a live Wi-Fi capture, TSO/GRO offload makes
frames larger than 1518 bytes routine, so large packets are grouped by flow
into one low-severity alert (with count, largest size and total bytes), and
long DNS names are grouped by source + domain suffix. The dashboard alerts
section states the full count ("Showing all N alerts (scroll inside the
table)") and offers All / High / Medium / Low severity filtering, so a
long alert list is never mistaken for the ~10 rows visible in the scroll
area. The synthetic demo is unchanged: 55 packets, exactly 6 alerts.

## Security and ethics

- **Authorized use only.** Only analyze captures from your own lab, your own
  devices, or networks where you have written permission. Never monitor other
  people's networks.
- **Live capture is least-privilege.** SentinelNet never runs as root and
  opens no raw sockets; only dumpcap (capability-scoped, wireshark group)
  touches the interface, with promiscuous mode off, an authorization gate,
  an interface allow-list, and packet/time caps.
- **No payload storage.** Credentials, page contents, and file data in a
  capture are discarded during parsing. Only metadata is kept.
- **Localhost only.** The dashboard never binds to a network interface.
  Uploads are size-capped and magic-byte validated; all packet-derived strings
  are escaped/`textContent`-rendered to prevent XSS from crafted captures.
- **Synthetic demo data** uses documentation IP ranges and `example.test`
  names, so demos never expose real traffic.

## Limitations (honest list)

- Classic PCAP only — PCAPNG is not supported yet.
- Ethernet linktype only (no raw-IP, Wi-Fi radiotap, or Linux cooked captures).
- IPv6 support is basic: no extension-header walk, so packets with hop-by-hop
  or routing headers may show as generic IP protocol numbers.
- No TCP stream reassembly: HTTP detection looks at single packets on port 80;
  DNS detection covers UDP/53 queries (not DNS-over-HTTPS/TLS, by design).
- Fragmented IP packets are not reassembled.
- Alert rules are simple thresholds over the whole capture, not a full IDS:
  expect false positives (authorized scanners, CDNs with long DNS names) and
  false negatives (slow scans under the threshold).
- The dashboard keeps one analysis in memory at a time and has no user
  accounts, because it is localhost-only.
- Live capture needs dumpcap and (on Kali) `wireshark` group membership;
  without promiscuous mode it sees this host's traffic plus broadcast, not
  other hosts' unicast. Live analysis re-parses the growing file on each
  refresh, which is fine at the 5,000-packet cap but is not a streaming IDS.

## Project layout

```
SentinelNet-Analyzer/
├── sentinelnet/          # application package (stdlib only)
│   ├── pcap.py           # PCAP parser + writer, from scratch
│   ├── generator.py      # synthetic demo traffic
│   ├── analyzer.py       # statistics, filters, alert rules
│   ├── storage.py        # SQLite persistence
│   ├── exporters.py      # JSON / CSV / HTML reports
│   ├── live.py           # live capture manager (dumpcap subprocess)
│   ├── dashboard.py      # localhost web UI + JSON API
│   └── cli.py            # command-line interface
├── tests/                # 76 unittest tests
├── docs/                 # architecture, interview guide, testing report
├── data/                 # demo pcap + SQLite db live here (git-ignored outputs)
├── packaging/            # .desktop launcher template
├── run.sh                # dashboard in the terminal
└── launch.sh             # desktop launcher: start if needed + open browser
```

## Running the tests

```bash
python3 -m unittest discover -s tests -v
```

See [docs/TESTING_REPORT.md](docs/TESTING_REPORT.md) for the recorded results
and [docs/INTERVIEW_GUIDE.md](docs/INTERVIEW_GUIDE.md) for how to present this
project in internship interviews.

## License

MIT — see [LICENSE](LICENSE). © Mithurshan Uthayakumar.
