"""JSON, CSV and standalone HTML report export (all strings escaped)."""
from __future__ import annotations

import csv
import html
import io
import json
from datetime import datetime, timezone

from .analyzer import Analysis

CSV_COLUMNS = ["number", "timestamp", "original_length", "protocol", "application",
               "src_ip", "src_port", "dst_ip", "dst_port", "tcp_flags",
               "dns_query", "dns_qtype", "http_method", "http_host",
               "payload_length", "summary"]

SEVERITY_COLORS = {"critical": "#ff4d6d", "high": "#ff7847",
                   "medium": "#ffb020", "low": "#4cc9f0"}


def export_json(analysis: Analysis) -> str:
    return json.dumps(analysis.to_dict(), indent=2)


def export_csv(analysis: Analysis) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=CSV_COLUMNS, extrasaction="ignore")
    writer.writeheader()
    for packet in analysis.packets:
        writer.writerow(packet.to_dict())
    return buffer.getvalue()


def _esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def export_html(analysis: Analysis) -> str:
    stats = analysis.statistics()
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    protocol_rows = "".join(
        f"<tr><td>{_esc(k)}</td><td>{v}</td></tr>" for k, v in stats["protocols"].items())
    alert_rows = "".join(
        f"<tr><td><span class='sev' style='background:{SEVERITY_COLORS.get(a.severity, '#888')}'>"
        f"{_esc(a.severity.upper())}</span></td><td>{_esc(a.title)}</td>"
        f"<td>{_esc(a.src_ip)} &rarr; {_esc(a.dst_ip)}</td><td>{a.count}</td>"
        f"<td>{_esc(a.evidence)}<br><em>{_esc(a.recommendation)}</em></td></tr>"
        for a in analysis.alerts) or "<tr><td colspan='5'>No alerts.</td></tr>"
    packet_rows = "".join(
        f"<tr><td>{p.number}</td><td>{_esc(p.display_protocol)}</td>"
        f"<td>{_esc(p.src_ip)}:{_esc(p.src_port if p.src_port is not None else '-')}</td>"
        f"<td>{_esc(p.dst_ip)}:{_esc(p.dst_port if p.dst_port is not None else '-')}</td>"
        f"<td>{p.original_length}</td><td>{_esc(p.summary)}</td></tr>"
        for p in analysis.packets[:1000])
    talker_rows = "".join(
        f"<tr><td>{_esc(t['ip'])}</td><td>{t['packets']}</td><td>{t['bytes']}</td></tr>"
        for t in stats["top_talkers"])
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SentinelNet Analyzer Report — {_esc(stats['source_name'])}</title>
<style>
body{{font-family:system-ui,sans-serif;background:#0b1220;color:#e6edf3;margin:2rem}}
h1{{color:#4cc9f0}} table{{border-collapse:collapse;width:100%;margin:1rem 0}}
th,td{{border:1px solid #26324a;padding:.45rem .6rem;text-align:left;vertical-align:top}}
th{{background:#16213a}} .sev{{color:#111;padding:.1rem .45rem;border-radius:.6rem;font-weight:700}}
.card{{background:#111a2e;border:1px solid #26324a;border-radius:.7rem;padding:1rem;margin:1rem 0}}
</style></head><body>
<h1>SentinelNet Analyzer Report</h1>
<p>Source: <strong>{_esc(stats['source_name'])}</strong> · Generated {generated} ·
Developed by Mithurshan Uthayakumar. Metadata only — no payloads are stored in this report.
Alerts are heuristics for human review, not proof of an attack.</p>
<div class="card"><h2>Summary</h2>
<p>{stats['packet_count']} packets · {stats['total_bytes']} bytes ·
{stats['duration_seconds']} seconds · {stats['alert_count']} alerts ·
{stats['parse']['skipped_malformed']} malformed skipped ·
{stats['parse']['truncated_records']} truncated records</p></div>
<div class="card"><h2>Protocols</h2><table><tr><th>Protocol</th><th>Packets</th></tr>{protocol_rows}</table></div>
<div class="card"><h2>Security alerts</h2>
<table><tr><th>Severity</th><th>Alert</th><th>Flow</th><th>Count</th><th>Evidence &amp; recommendation</th></tr>{alert_rows}</table></div>
<div class="card"><h2>Top talkers</h2><table><tr><th>IP</th><th>Packets</th><th>Bytes</th></tr>{talker_rows}</table></div>
<div class="card"><h2>Packets (first 1000)</h2>
<table><tr><th>#</th><th>Protocol</th><th>Source</th><th>Destination</th><th>Bytes</th><th>Summary</th></tr>{packet_rows}</table></div>
</body></html>"""
