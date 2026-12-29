"""SQLite storage for analysis runs, packet metadata and alerts.

No payload column exists anywhere in this schema, by design.
"""
from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any

from .analyzer import Analysis
from .models import Alert, PacketRecord

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_name TEXT NOT NULL,
    created_at REAL NOT NULL,
    packet_count INTEGER NOT NULL,
    alert_count INTEGER NOT NULL,
    statistics_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS packets (
    run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    number INTEGER NOT NULL,
    timestamp REAL NOT NULL,
    captured_length INTEGER NOT NULL,
    original_length INTEGER NOT NULL,
    src_mac TEXT, dst_mac TEXT, ethertype INTEGER, vlan_id INTEGER,
    protocol TEXT, application TEXT, src_ip TEXT, dst_ip TEXT,
    ip_version INTEGER, ttl INTEGER, src_port INTEGER, dst_port INTEGER,
    tcp_flags TEXT, icmp_type INTEGER, icmp_code INTEGER,
    arp_operation INTEGER, dns_query TEXT, dns_qtype TEXT,
    http_method TEXT, http_host TEXT, payload_length INTEGER, summary TEXT,
    PRIMARY KEY (run_id, number)
);
CREATE TABLE IF NOT EXISTS alerts (
    run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    rule_id TEXT NOT NULL, title TEXT NOT NULL, severity TEXT NOT NULL,
    src_ip TEXT, dst_ip TEXT, count INTEGER NOT NULL,
    first_seen REAL, last_seen REAL, evidence TEXT,
    explanation TEXT, recommendation TEXT, packet_numbers_json TEXT
);
"""

PACKET_COLUMNS = ["number", "timestamp", "captured_length", "original_length",
                  "src_mac", "dst_mac", "ethertype", "vlan_id", "protocol",
                  "application", "src_ip", "dst_ip", "ip_version", "ttl",
                  "src_port", "dst_port", "tcp_flags", "icmp_type", "icmp_code",
                  "arp_operation", "dns_query", "dns_qtype", "http_method",
                  "http_host", "payload_length", "summary"]


class Storage:
    def __init__(self, db_path: str | Path = "data/sentinelnet.db") -> None:
        self.db_path = Path(db_path)
        if str(db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(db_path))
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "Storage":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def save_analysis(self, analysis: Analysis) -> int:
        stats = analysis.statistics()
        cur = self.conn.execute(
            "INSERT INTO runs (source_name, created_at, packet_count, alert_count,"
            " statistics_json) VALUES (?, ?, ?, ?, ?)",
            (analysis.source_name, time.time(), len(analysis.packets),
             len(analysis.alerts), json.dumps(stats)))
        run_id = int(cur.lastrowid)
        placeholders = ", ".join("?" for _ in PACKET_COLUMNS)
        self.conn.executemany(
            f"INSERT INTO packets (run_id, {', '.join(PACKET_COLUMNS)})"
            f" VALUES (?, {placeholders})",
            [[run_id] + [getattr(p, c) for c in PACKET_COLUMNS] for p in analysis.packets])
        self.conn.executemany(
            "INSERT INTO alerts (run_id, rule_id, title, severity, src_ip, dst_ip,"
            " count, first_seen, last_seen, evidence, explanation, recommendation,"
            " packet_numbers_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [[run_id, a.rule_id, a.title, a.severity, a.src_ip, a.dst_ip, a.count,
              a.first_seen, a.last_seen, a.evidence, a.explanation, a.recommendation,
              json.dumps(a.packet_numbers)] for a in analysis.alerts])
        self.conn.commit()
        return run_id

    def list_runs(self) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT id, source_name, created_at, packet_count, alert_count"
            " FROM runs ORDER BY id DESC").fetchall()
        return [dict(r) for r in rows]

    def load_run(self, run_id: int) -> dict[str, Any] | None:
        run = self.conn.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
        if run is None:
            return None
        packets = [PacketRecord.from_dict(dict(r)) for r in self.conn.execute(
            "SELECT * FROM packets WHERE run_id = ? ORDER BY number", (run_id,))]
        alerts = []
        for r in self.conn.execute("SELECT * FROM alerts WHERE run_id = ?", (run_id,)):
            data = dict(r)
            data["packet_numbers"] = json.loads(data.pop("packet_numbers_json") or "[]")
            data.pop("run_id", None)
            alerts.append(Alert.from_dict(data))
        return {"id": run["id"], "source_name": run["source_name"],
                "created_at": run["created_at"],
                "statistics": json.loads(run["statistics_json"]),
                "packets": packets, "alerts": alerts}
