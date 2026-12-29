import base64
import csv
import io
import json
import threading
import unittest
import urllib.request
from http.server import ThreadingHTTPServer

from sentinelnet.analyzer import analyze
from sentinelnet.dashboard import INDEX_HTML, DashboardApp, make_handler
from sentinelnet.exporters import export_csv, export_html, export_json
from sentinelnet.generator import generate_demo_pcap
from sentinelnet.pcap import parse_pcap_bytes
from sentinelnet.storage import Storage


def demo_analysis():
    return analyze(parse_pcap_bytes(generate_demo_pcap()), "synthetic-demo.pcap")


class StorageTests(unittest.TestCase):
    def test_sqlite_round_trip(self):
        analysis = demo_analysis()
        with Storage(":memory:") as store:
            run_id = store.save_analysis(analysis)
            runs = store.list_runs()
            self.assertEqual(len(runs), 1)
            self.assertEqual(runs[0]["packet_count"], len(analysis.packets))
            loaded = store.load_run(run_id)
            self.assertIsNotNone(loaded)
            self.assertEqual(len(loaded["packets"]), len(analysis.packets))
            self.assertEqual(len(loaded["alerts"]), len(analysis.alerts))
            self.assertEqual(loaded["packets"][0].summary, analysis.packets[0].summary)
            self.assertEqual({a.rule_id for a in loaded["alerts"]},
                             {a.rule_id for a in analysis.alerts})

    def test_load_missing_run(self):
        with Storage(":memory:") as store:
            self.assertIsNone(store.load_run(999))

    def test_schema_has_no_payload_column(self):
        with Storage(":memory:") as store:
            cols = [r[1] for r in store.conn.execute("PRAGMA table_info(packets)")]
            self.assertNotIn("payload", cols)
            self.assertIn("payload_length", cols)


class ExportTests(unittest.TestCase):
    def setUp(self):
        self.analysis = demo_analysis()

    def test_json_export(self):
        data = json.loads(export_json(self.analysis))
        self.assertEqual(data["tool"], "SentinelNet Analyzer")
        self.assertEqual(len(data["packets"]), len(self.analysis.packets))
        self.assertTrue(data["alerts"])

    def test_csv_export(self):
        rows = list(csv.DictReader(io.StringIO(export_csv(self.analysis))))
        self.assertEqual(len(rows), len(self.analysis.packets))
        self.assertIn("summary", rows[0])

    def test_html_export_standalone_and_escaped(self):
        evil = analyze(parse_pcap_bytes(generate_demo_pcap()),
                       "<script>alert(1)</script>.pcap")
        page = export_html(evil)
        self.assertIn("<!DOCTYPE html>", page)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertNotIn("http://cdn", page)
        self.assertNotIn("https://cdn", page)


class DashboardAppTests(unittest.TestCase):
    def test_load_demo(self):
        app = DashboardApp()
        data = app.load_demo()
        self.assertIn("SYNTHETIC", data["statistics"]["source_name"])
        self.assertGreaterEqual(data["statistics"]["alert_count"], 6)

    def test_alerts_section_has_count_line_and_severity_filter(self):
        # The owner saw 447 alerts but only ~10 visible rows (scroll area);
        # the page must state the full count and offer severity filtering.
        self.assertIn('id="alertCount"', INDEX_HTML)
        self.assertIn("Showing all 0 alerts (scroll inside the table)", INDEX_HTML)
        self.assertIn("Showing all ", INDEX_HTML)
        self.assertIn("scroll inside the table", INDEX_HTML)
        for severity in ("all", "high", "medium", "low"):
            self.assertIn(f'data-sev-filter="{severity}"', INDEX_HTML)
        self.assertIn("renderAlerts", INDEX_HTML)
        self.assertIn("alertSeverityFilter", INDEX_HTML)
        # Alert fields still render via textContent (XSS-safe), never innerHTML.
        self.assertNotIn("innerHTML", INDEX_HTML)

    def test_upload_round_trip(self):
        app = DashboardApp()
        payload = {"filename": "demo.pcap",
                   "data_base64": base64.b64encode(generate_demo_pcap()).decode()}
        data = app.analyze_upload(payload)
        self.assertEqual(data["statistics"]["source_name"], "demo.pcap")

    def test_upload_rejects_bad_magic(self):
        app = DashboardApp()
        payload = {"filename": "x.pcap",
                   "data_base64": base64.b64encode(b"not a pcap file at all").decode()}
        with self.assertRaises(ValueError):
            app.analyze_upload(payload)

    def test_upload_rejects_bad_base64(self):
        app = DashboardApp()
        with self.assertRaises(ValueError):
            app.analyze_upload({"filename": "x.pcap", "data_base64": "!!!"})

    def test_upload_rejects_oversized(self):
        app = DashboardApp()
        big = base64.b64encode(b"\xd4\xc3\xb2\xa1" + b"\x00" * (10 * 1024 * 1024)).decode()
        with self.assertRaises(ValueError):
            app.analyze_upload({"filename": "big.pcap", "data_base64": big})

    def test_export_requires_analysis_first(self):
        app = DashboardApp()
        with self.assertRaises(LookupError):
            app.export("json")

    def test_export_formats(self):
        app = DashboardApp()
        app.load_demo()
        for fmt, needle in (("json", "SentinelNet"), ("csv", "summary"),
                            ("html", "<!DOCTYPE html>")):
            body, _ctype, filename = app.export(fmt)
            self.assertIn(needle, body)
            self.assertTrue(filename.startswith("sentinelnet"))
        with self.assertRaises(ValueError):
            app.export("xml")


class DashboardHttpSmokeTests(unittest.TestCase):
    def test_localhost_server_endpoints_and_headers(self):
        app = DashboardApp()
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(app))
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as resp:
                page = resp.read().decode()
                self.assertEqual(resp.status, 200)
                self.assertIn("Sentinel", page)
                self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
                self.assertIn("frame-ancestors 'none'",
                              resp.headers.get("Content-Security-Policy", ""))
            req = urllib.request.Request(f"http://127.0.0.1:{port}/api/demo",
                                         data=b"", method="POST")
            with urllib.request.urlopen(req, timeout=5) as resp:
                data = json.loads(resp.read())
                self.assertGreaterEqual(data["statistics"]["alert_count"], 6)
            with urllib.request.urlopen(
                    f"http://127.0.0.1:{port}/api/export?format=csv", timeout=5) as resp:
                self.assertIn("summary", resp.read().decode())
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health",
                                        timeout=5) as resp:
                self.assertEqual(json.loads(resp.read())["status"], "ok")
        finally:
            server.shutdown()
            server.server_close()


class CliTests(unittest.TestCase):
    def test_cli_generate_and_analyze(self):
        import tempfile
        from pathlib import Path

        from sentinelnet.cli import main
        with tempfile.TemporaryDirectory() as tmp:
            pcap = str(Path(tmp) / "demo.pcap")
            report = str(Path(tmp) / "report.json")
            self.assertEqual(main(["generate-demo", "--output", pcap]), 0)
            self.assertEqual(main(["analyze", pcap, "--no-db", "--export", "json",
                                   "--output", report]), 0)
            self.assertIn("SentinelNet", Path(report).read_text())

    def test_cli_missing_file_returns_2(self):
        from sentinelnet.cli import main
        self.assertEqual(main(["analyze", "/nonexistent/nope.pcap", "--no-db"]), 2)


if __name__ == "__main__":
    unittest.main()
