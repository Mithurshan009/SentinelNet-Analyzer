"""Command-line interface: python -m sentinelnet <command>."""
from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

from . import __version__
from .analyzer import analyze
from .dashboard import DEFAULT_PORT, serve
from .exporters import export_csv, export_html, export_json
from .generator import generate_demo_pcap
from .live import LiveCapture, LiveCaptureError
from .pcap import PcapError, parse_pcap_file
from .storage import Storage

EXPORTERS = {"json": export_json, "csv": export_csv, "html": export_html}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinelnet",
        description="SentinelNet Analyzer — offline and live (authorized) PCAP "
                    "analysis for education. Metadata only: payloads and "
                    "credentials are never stored. Only capture or analyze "
                    "traffic from networks you own or have permission to inspect.")
    parser.add_argument("--version", action="version", version=f"SentinelNet Analyzer {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    demo = sub.add_parser("generate-demo", help="Write a synthetic demo PCAP")
    demo.add_argument("--output", default="data/synthetic-demo.pcap",
                      help="Output path (default: data/synthetic-demo.pcap)")

    ana = sub.add_parser("analyze", help="Analyze a PCAP file and print a report")
    ana.add_argument("pcap", help="Path to a classic .pcap file")
    ana.add_argument("--protocol", help="Only show packets of this protocol (e.g. TCP, DNS, HTTP)")
    ana.add_argument("--ip", help="Only show packets involving this IP address")
    ana.add_argument("--port", type=int, help="Only show packets involving this port")
    ana.add_argument("--export", choices=sorted(EXPORTERS), help="Export a report in this format")
    ana.add_argument("--output", help="Report output path (default: sentinelnet-report.<format>)")
    ana.add_argument("--db", default="data/sentinelnet.db",
                     help="SQLite database path (default: data/sentinelnet.db)")
    ana.add_argument("--no-db", action="store_true", help="Do not save this run to SQLite")

    live = sub.add_parser(
        "live", help="Live-capture your own interface via dumpcap (no sudo, "
                     "no promiscuous mode, max 5000 packets / 300 seconds)")
    live.add_argument("--interface", required=True,
                      help="Interface to capture, e.g. lo or wlan0")
    live.add_argument("--seconds", type=int, default=10,
                      help="Capture duration in seconds, 1-300 (default: 10)")
    live.add_argument("--i-am-authorized", action="store_true",
                      help="Required: confirm you own this network or have "
                           "permission to capture on it")
    live.add_argument("--db", default="data/sentinelnet.db",
                      help="SQLite database path (default: data/sentinelnet.db)")
    live.add_argument("--no-db", action="store_true",
                      help="Do not save this run to SQLite")

    srv = sub.add_parser("serve", help="Start the dashboard on 127.0.0.1")
    srv.add_argument("--port", type=int, default=DEFAULT_PORT,
                     help=f"Port on 127.0.0.1 (default: {DEFAULT_PORT})")
    srv.add_argument("--db", default="data/sentinelnet.db",
                     help="SQLite database path (default: data/sentinelnet.db)")
    return parser


def _print_report(analysis) -> None:  # type: ignore[no-untyped-def]
    stats = analysis.statistics()
    print(f"SentinelNet Analyzer — {stats['source_name']}")
    print(f"Packets: {stats['packet_count']}  Bytes: {stats['total_bytes']}  "
          f"Duration: {stats['duration_seconds']}s  "
          f"Malformed skipped: {stats['parse']['skipped_malformed']}  "
          f"Truncated: {stats['parse']['truncated_records']}")
    print("Protocols: " + (", ".join(f"{k}={v}" for k, v in stats["protocols"].items()) or "none"))
    print("Top talkers: " + (", ".join(f"{t['ip']} ({t['packets']})"
                                       for t in stats["top_talkers"][:5]) or "none"))
    print(f"\nAlerts ({stats['alert_count']}) — heuristics for human review:")
    if not analysis.alerts:
        print("  none")
    for alert in analysis.alerts:
        print(f"  [{alert.severity.upper()}] {alert.title} "
              f"({alert.src_ip} -> {alert.dst_ip}, x{alert.count})")
        print(f"      {alert.evidence}")
        print(f"      Recommendation: {alert.recommendation}")


def main(argv: list[str] | None = None, live_capture: LiveCapture | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "generate-demo":
            data = generate_demo_pcap(args.output)
            print(f"Synthetic demo PCAP written to {args.output} ({len(data)} bytes).")
            print("It contains invented traffic only — no real network was captured.")
            return 0
        if args.command == "analyze":
            parsed = parse_pcap_file(args.pcap)
            analysis = analyze(parsed, Path(args.pcap).name, protocol=args.protocol,
                               ip=args.ip, port=args.port)
            _print_report(analysis)
            if not args.no_db:
                with Storage(args.db) as store:
                    run_id = store.save_analysis(analysis)
                print(f"\nSaved to SQLite as run #{run_id} ({args.db}).")
            if args.export:
                output = args.output or f"sentinelnet-report.{args.export}"
                Path(output).write_text(EXPORTERS[args.export](analysis), encoding="utf-8")
                print(f"{args.export.upper()} report written to {output}.")
            return 0
        if args.command == "live":
            if not args.i_am_authorized:
                print("Error: live capture refused. Re-run with "
                      "--i-am-authorized only if you own this network or "
                      "have permission to capture on it.", file=sys.stderr)
                return 2
            if not 1 <= args.seconds <= 300:
                print("Error: --seconds must be between 1 and 300.",
                      file=sys.stderr)
                return 2
            capture = live_capture if live_capture is not None else LiveCapture()
            capture.start(args.interface, authorized=True)
            print(f"Live capturing on {args.interface} for {args.seconds}s "
                  "(no promiscuous mode, metadata only)... Ctrl+C to stop early.")
            try:
                time.sleep(args.seconds)
            except KeyboardInterrupt:
                print("\nStopping early.")
            capture.stop()
            analysis = capture.last_analysis
            if analysis is None:
                print("Error: no analysis was produced.", file=sys.stderr)
                return 2
            _print_report(analysis)
            if not args.no_db:
                with Storage(args.db) as store:
                    run_id = store.save_analysis(analysis)
                print(f"\nSaved to SQLite as run #{run_id} ({args.db}).")
            return 0
        if args.command == "serve":
            serve(port=args.port, db_path=args.db)
            return 0
    except FileNotFoundError:
        print(f"Error: file not found: {getattr(args, 'pcap', '')}", file=sys.stderr)
        return 2
    except LiveCaptureError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except PcapError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    return 1
