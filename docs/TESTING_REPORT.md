# SentinelNet Analyzer — Testing Report

Date: 2026-12-29 · Version: 1.4.0 (network analyzer only) · Environment:
Python 3.12 (code targets Python 3.10+, standard library only) · All traffic
used in testing is synthetic or hand-built in the tests. Live-capture tests
use a fake dumpcap; no real network was captured in the build environment.

## v1.4.0 verification (2026-12-29)

SentinelNet Analyzer v1.4.0 is a network analyzer: offline PCAP analysis,
synthetic demo, alerts, filtering, exports, SQLite, and authorized live
capture on Wi-Fi, Ethernet, and loopback interfaces.

Real results of the v1.4.0 verification run:

- Full suite: **Ran 77 tests, OK**.
- Dashboard smoke (localhost): health reports version 1.4.0;
  `/api/interfaces` works and labels interface types; synthetic demo
  still **55 packets / 6 alerts**.
- CLI help lists only `generate-demo`, `analyze`, `live`, `serve`;
  `--version` reports 1.4.0.

Historical v1.1.1 results follow unchanged.

## Automated test suite

Command:

```bash
python3 -m unittest discover -s tests -v
```

Actual result of the recorded run:

```
Ran 76 tests in 3.674s
OK
```

**76 passed, 0 failed, 0 skipped** (69 from v1.1.0, all still passing, plus
7 new alert-grouping/dashboard tests in v1.1.1). Breakdown:

| File | Tests | Covers |
|---|---|---|
| `tests/test_pcap.py` | 20 | TCP flags/ports, UDP+DNS, HTTP method/host (incl. proof that credentials/path/body are **not** stored), ICMP, ARP, VLAN, IPv6 DNS, unknown EtherType, big-endian, nanosecond timestamps, bad magic, unsupported linktype, truncated record, malformed packet skipped, truncated IP header, malformed DNS |
| `tests/test_analyzer.py` | 22 | All six alert rules with positive **and** negative cases, alert guidance fields, large-packet grouping by flow (50 same-flow packets → 1 alert with count/max/total; different flows separate), long-DNS grouping by source + suffix (20 queries → 1 alert; different suffix/source separate; longest example truncated safely), protocol/IP/port/combined filters, statistics shape, timeline sums to packet count, demo contains all six patterns, demo exact counts (55 packets / 6 alerts), empty capture |
| `tests/test_storage_export_dashboard.py` | 17 | Alerts section count line + All/High/Medium/Low severity filter present in dashboard HTML (and no `innerHTML`),  SQLite round-trip, missing run, schema has no payload column, JSON/CSV/HTML export, HTML escaping of a `<script>` filename, dashboard demo/upload, upload rejection (bad magic, bad base64, >10 MB), export-before-analysis, export formats, localhost HTTP smoke test with security headers, CLI generate+analyze, CLI missing-file exit code |
| `tests/test_live.py` | 17 | Interface filtering (tailscale/tun/wg/docker excluded, loopback kept + marked), start refused without authorization (incl. truthy non-boolean values), start refused for invalid/injection-style interface names, safe dumpcap argument list (`-p`, `-F pcap`, `-c 5000`, validated `-i`), double-start refused, stop terminates and returns final analysis with alerts, status before start, status tolerates partial/growing capture files at 5 truncation points, dumpcap failure surfaces wireshark-group hint, auto-stop after the 300 s cap, dashboard live endpoints (interfaces, authorization boolean enforcement, export after live), HTTP live flow (403 without authorization, authorized start/status/stop, live panel present), CLI refuses without `--i-am-authorized`, CLI seconds validation (0 and 301 rejected), CLI live run against fake dumpcap |

## End-to-end verification (manual, recorded)

Commands run against the synthetic demo:

```bash
python3 -m sentinelnet generate-demo --output demo.pcap
# Synthetic demo PCAP written to demo.pcap (6902 bytes).

python3 -m sentinelnet analyze demo.pcap
# Packets: 55  Bytes: 5998  Duration: 1.1s  Malformed skipped: 0  Truncated: 0
# Protocols: ICMP=28, TCP=16, HTTPS=4, DNS=3, ARP=2, HTTP=1, UDP=1
# Alerts (6): port-scan [HIGH], suspicious-port 4444 [HIGH],
#   icmp-burst [MEDIUM], cleartext-http [MEDIUM],
#   dns-long-subdomain [MEDIUM], large-packet [LOW]
```

Exports verified on disk: `report.json` (54,906 bytes), `report.csv`
(6,838 bytes, header + 55 rows), `report.html` (12,966 bytes, standalone).
SQLite run saved and reloaded in tests. Protocol filter verified:
`--protocol DNS` correctly narrowed 55 packets to 3.

Dashboard verified with curl against a temporary localhost instance
(port 18765, then stopped):

```
GET  /                  -> 200, <title>SentinelNet Analyzer</title>
GET  /api/health        -> {"status": "ok", ..., "bind": "127.0.0.1 only"}
POST /api/demo          -> 55 packets, 6 alerts:
                           [cleartext-http, dns-long-subdomain, icmp-burst,
                            large-packet, port-scan, suspicious-port]
GET  /api/export?format=html -> standalone HTML report
HEAD /                  -> 200 with Content-Security-Policy,
                           X-Content-Type-Options: nosniff,
                           X-Frame-Options: DENY, Referrer-Policy: no-referrer
```

One defect was found and fixed during verification: `HEAD` requests
initially returned 501; a `do_HEAD` handler was added and re-verified.

## Live capture verification (v1.1.0, recorded)

Dashboard smoke test against a temporary localhost instance (ephemeral port,
then stopped), plus CLI refusal check:

```
GET  /api/health        -> 200 {"status": "ok", "version": "1.1.0", ...}
GET  /api/interfaces    -> 200 {"interfaces": [{"name": "lo", "loopback": true, ...}, ...]}
GET  /api/live/status   -> 200 {"live": {"running": false, "max_packets": 5000,
                                 "max_seconds": 300, "promiscuous": false, ...}}
POST /api/live/start {"interface": "lo"}            -> 403 authorization error
python3 -m sentinelnet live --interface lo --seconds 5
  -> Error: live capture refused... (exit code 2, nothing captured)
python3 -m sentinelnet --version -> SentinelNet Analyzer 1.1.0
```

Authorized start/status/stop over HTTP was verified in the test suite with a
fake dumpcap writing a synthetic PCAP (packet count and alerts flow through
the same render/export path). **Not yet verified:** a real dumpcap capture —
that happens on the owner's Kali (loopback first), where dumpcap with
capture capabilities and `wireshark` group membership were confirmed.

## Alert-grouping verification (v1.1.1, recorded)

Motivation: a real live `wlan0` capture on the owner's Kali produced 447
alerts, almost all per-packet large-packet alerts (TSO/GRO offload makes
>1518-byte frames routine on Wi-Fi), while the dashboard scroll area showed
only ~10 rows. Fixes: large-packet alerts grouped by
(source, destination, protocol) with count / largest size / total bytes;
long-DNS alerts grouped by (source, last-two-labels suffix) with count and
longest example (truncated); dashboard alerts section now shows
"Showing all N alerts (scroll inside the table)" plus All / High / Medium /
Low severity filter buttons with a live visible count.

Hand-built regression check (synthetic records, run in the build
environment): 440 large packets on one flow + 7 long DNS queries under one
suffix = 447 packets → **2 grouped alerts** (large-packet count 440,
dns-long-subdomain count 7), instead of 447 individual alerts. The
synthetic demo is unchanged: 55 packets, exactly 6 alerts (asserted in
tests). Full suite after the fix: **Ran 76 tests, OK**.

## What was NOT tested

- No real live capture in the build environment (fake dumpcap only, by
  design). Real capture depends on dumpcap flushing packets to the file
  promptly; if the dashboard count lags, that is dumpcap buffering, and the
  final analysis on Stop is authoritative.
- No real-world PCAP from Wireshark/tcpdump was available in the build
  environment; parser correctness rests on hand-built frames, the generator
  round-trip, and format-level tests. First thing to do on Kali: live-capture
  loopback, then your own WLAN, and compare with Wireshark.
- Browser rendering was verified via HTTP responses and the embedded page
  source, not with a graphical browser.
- Performance on very large captures (100k+ packets) was not benchmarked;
  the dashboard renders at most 500 packet rows and the HTML report 1000.

## Known limitations

Classic PCAP + Ethernet linktype only (no PCAPNG/radiotap); basic IPv6
without extension-header walk; no IP fragment or TCP stream reassembly;
single-packet HTTP (port 80) and DNS (UDP/53) heuristics; whole-capture
alert thresholds (slow scans under threshold are missed; authorized scanners
look like attacks). See README "Limitations" for the full honest list.
