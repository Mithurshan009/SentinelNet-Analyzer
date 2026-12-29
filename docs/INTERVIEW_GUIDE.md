# Interview Guide — Presenting SentinelNet Analyzer

For Mithurshan Uthayakumar. Use this to prepare for internship interviews.

## First, an honesty note

This project was built with AI assistance (Muse). That is normal and
increasingly expected — but **you** must be able to explain it. Before any
interview:

1. Read every module in `sentinelnet/` until you can explain what each
   function does without looking.
2. Run the demo, break things on purpose (change a threshold, corrupt a
   packet), and watch what happens.
3. If asked "did you write this yourself?", be transparent: *"I designed the
   project and built it with AI assistance, then studied and tested every
   part. I can walk you through how it works."* Interviewers respect honesty
   and understanding far more than a claim that collapses under one follow-up
   question. Never claim test results or features that are not real — the
   testing report in this repo records exactly what was run.

## The 60-second pitch

> "SentinelNet Analyzer is a network traffic analyzer I built as a
> portfolio project. It parses PCAP files from scratch in pure Python — no
> Scapy — extracting Ethernet, IP, TCP, UDP, DNS and HTTP metadata. It
> computes statistics like top talkers and conversations, and runs six
> heuristic detection rules: port scans, cleartext HTTP, possible DNS
> tunneling, ICMP bursts, suspicious ports, and oversized packets. Results go
> into SQLite and a localhost dashboard with JSON, CSV and HTML export. Two
> design choices I'm proud of: payloads are never stored, only metadata, and
> it ships with a synthetic traffic generator so anyone can demo it safely
> without capturing a real network. It also has an authorized live-capture
> mode through dumpcap — no sudo, no promiscuous mode — for my own lab. It
> has 76 automated tests."

## Live demo script (2 minutes)

1. `python3 -m sentinelnet serve` → open the dashboard.
2. Click **Load synthetic demo**. Point out: 55 packets, 6 alerts.
3. Walk the alerts top-down: port scan (15+ ports, SYN only), suspicious
   port 4444, ICMP burst, cleartext HTTP, long DNS name, large packet.
   For each: what fired, why it matters, what you'd check next.
4. Filter packets by protocol = DNS, then by port = 4444.
5. Export the HTML report and open it.
6. Mention: "All of this traffic is synthetic — documentation IPs and
   example.test names — so the demo is safe anywhere."
7. Optional live demo (your own machine only): in the Live capture panel
   pick `lo`, tick the authorization box, Start, then run `ping 127.0.0.1`
   in a terminal and watch the packet count climb; Stop and export the
   report. Explain the caps and why promiscuous mode is off.

## How each part works (be ready to explain)

- **PCAP format:** 24-byte global header (magic bytes tell endianness and
  timestamp resolution), then per-packet records (timestamp, captured length,
  original length, frame bytes). My parser validates lengths before trusting
  them.
- **Ethernet/VLAN:** destination/source MAC, EtherType; `0x8100` means a
  4-byte VLAN tag follows before the real EtherType.
- **IPv4:** header length is in 4-byte words; protocol field selects TCP (6),
  UDP (17), ICMP (1). **IPv6:** fixed 40-byte header, next-header field.
- **TCP:** ports, data-offset header length, flag byte (SYN/ACK/PSH/…).
  A scan is many SYNs to distinct ports without completing handshakes.
- **UDP/DNS:** DNS question = length-prefixed labels ending in a zero byte,
  then QTYPE/QCLASS. Long labels can encode exfiltrated data (tunneling).
- **HTTP:** request line starts with a method; I keep only method + Host and
  discard the rest — that's the privacy design.
- **Alerts:** simple, tunable thresholds with evidence + explanation +
  recommendation. Heuristics, not proof — false positives exist (authorized
  scanners, CDN DNS names) and I say so in the UI. Repeated findings are
  grouped (large packets by flow, long DNS names by source + suffix) so a
  live capture doesn't produce hundreds of identical low-severity alerts —
  alert fatigue is a real detection-engineering problem, and the dashboard
  shows the full alert count with severity filtering.
- **Storage:** SQLite, three tables, parameterized queries, no payload column.
- **Dashboard security:** localhost-only bind, 10 MB upload cap, magic-byte
  validation, CSP headers, and `textContent` rendering so a crafted DNS name
  can't XSS the analyst — a real attack class against security tools.
- **Generator:** builds frames byte-by-byte with correct checksums; doubles
  as test fixtures and documentation of the formats.
- **Live capture:** offline analysis reads a recorded PCAP file; live capture
  records one in real time. SentinelNet delegates capture to Wireshark's
  `dumpcap` subprocess — the same privilege-separation design Wireshark uses:
  a tiny helper holds the capture capabilities (`cap_net_admin,cap_net_raw`,
  gated by the `wireshark` group) while the big application stays
  unprivileged, so a bug in my dashboard can never become a root bug. I add
  `-p` (no promiscuous mode), an authorization confirmation, an interface
  allow-list that excludes tunnels like Tailscale, and hard caps
  (5,000 packets / 5 minutes). The growing file is re-parsed by the same
  metadata-only parser, tolerating a partially written last packet.

## Likely questions and honest answers

**Why not use Scapy or Wireshark?**
"Wireshark is what I'd use on the job. Building the parser myself taught me
the actual byte layouts, and zero dependencies means it runs anywhere,
including a fresh Kali. I can explain every field because I parsed it."

**Is this an IDS?**
"No — it's an analyzer (offline files, plus authorized live capture of my
own interface) with six heuristic rules. A real IDS (Snort,
Suricata, Zeek) does stream reassembly, signatures, and much more. My
limitations section says exactly where SentinelNet stops."

**How do you handle malformed packets?**
"Bounds-check everything, count and skip bad packets, never crash. There are
tests for truncated records, short headers, and garbage DNS. Captures are
untrusted input."

**What about encrypted traffic?**
"I only see metadata — that's realistic. HTTPS shows as flows to port 443;
DNS-over-HTTPS would hide queries entirely, which is itself a detection
consideration. I never try to decrypt anything."

**False positives?**
"Yes, by design trade-off. An authorized vulnerability scan looks identical
to a hostile port scan at this layer. That's why alerts say 'possible' and
include what to verify. Tuning thresholds is a named-constant change."

**Why dumpcap instead of raw sockets / Scapy sniffing?**
"Least privilege. Raw sockets would force the whole dashboard to run as
root. dumpcap is a small, audited helper with file capabilities, usable by
the `wireshark` group, so SentinelNet stays unprivileged — exactly how
Wireshark separates capture from analysis. I also disable promiscuous mode
and cap packets/time, so the feature can't quietly become a sniffer for
other people's traffic."

**Live vs offline — when each?**
"Offline is for investigation and safe demos: reproducible, shareable,
testable. Live is for watching my own lab in real time — numbers change as
traffic flows. Both feed the identical parser and alert rules, so results
are consistent; the demo's fixed 55 packets / 6 alerts are a feature for
testing, not a bug."

**What would you add next?**
"PCAPNG support, TCP stream reassembly for better HTTP detection, IPv6
extension headers, time-windowed scan detection (slow scans evade
whole-capture thresholds), and maybe a Suricata-style rule file. In that
order, because each is testable."

**How did you test it?**
"76 unittest tests: parser per protocol, both endiannesses, nanosecond
timestamps, truncation, alert rules positive *and* negative, filters, SQLite
round-trip, export escaping, dashboard API including upload rejection, and a
localhost HTTP smoke test, and live-capture tests with a fake dumpcap —
authorization refusal, interface validation, double-start refusal, partial
growing files, auto-stop at the time cap. The testing report records the
real run."

**Ethics / authorization?**
"Live capture only runs after I confirm I own the network or have
permission — the UI checkbox and the CLI flag are enforced in code, not just
documentation. Promiscuous mode is off, tunnels are excluded, captures are
capped, payloads are never stored, and the demo data is synthetic. Those
rules are in the README and in the code."

## Concepts to revise before the interview

OSI layers vs. the headers you parse; TCP three-way handshake and why SYN
scans work; DNS resolution and tunneling; HTTP vs HTTPS; what a PCAP is;
checksums; SQL injection and why parameterized queries prevent it; XSS and
why `textContent` + CSP matter; least privilege (no root, dumpcap capability separation, localhost bind);
false positives/negatives in detection engineering.
