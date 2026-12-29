"""Live-capture tests. dumpcap is faked; no real capture happens here."""
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from sentinelnet.cli import main
from sentinelnet.dashboard import DashboardApp, make_handler
from sentinelnet.generator import generate_demo_pcap
from sentinelnet.live import LiveCapture, LiveCaptureError, list_interfaces

FAKE_INTERFACES = [
    {"name": "lo", "loopback": True, "label": "lo (loopback — this machine only)"},
    {"name": "wlan0", "loopback": False, "label": "wlan0"},
]


class FakeProcess:
    """Stands in for dumpcap: writes a synthetic pcap, runs until terminated."""

    def __init__(self, command, write_packets=True, fail=False):
        self.command = command
        self.returncode = None
        self.terminated = False
        if fail:
            self.returncode = 1
            return
        if write_packets:
            output = Path(command[command.index("-w") + 1])
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_bytes(generate_demo_pcap())

    def poll(self):
        return self.returncode

    def terminate(self):
        self.terminated = True
        self.returncode = 0

    def kill(self):
        self.returncode = -9

    def wait(self, timeout=None):
        return self.returncode

    def communicate(self, timeout=None):
        return "", "dumpcap: permission denied (fake)"


def make_capture(tmp, fake=None, clock=None):
    created = {}

    def factory(command, **kwargs):
        proc = (fake or FakeProcess)(command)
        created["process"] = proc
        created["command"] = command
        return proc

    capture = LiveCapture(
        capture_path=Path(tmp) / "live-capture.pcap",
        dumpcap_path="/usr/bin/dumpcap",
        interfaces_provider=lambda: list(FAKE_INTERFACES),
        popen_factory=factory,
        clock=clock or (lambda: 1000.0),
    )
    return capture, created


class InterfaceListingTests(unittest.TestCase):
    def test_tunnels_excluded_loopback_kept(self):
        names = [i["name"] for i in list_interfaces(
            ["lo", "wlan0", "tailscale0", "tun0", "wg0", "docker0", "eth0"])]
        self.assertEqual(names, ["lo", "eth0", "wlan0"])

    def test_loopback_marked(self):
        interfaces = list_interfaces(["wlan0", "lo"])
        self.assertTrue(interfaces[0]["loopback"])
        self.assertIn("loopback", interfaces[0]["label"])

    def test_interface_types_and_direction_labels(self):
        interfaces = {i["name"]: i for i in list_interfaces(
            ["lo", "wlan0", "eth0", "enp3s0", "wlp2s0"])}
        self.assertEqual(interfaces["wlan0"]["type"], "Wi-Fi")
        self.assertEqual(interfaces["wlp2s0"]["type"], "Wi-Fi")
        self.assertEqual(interfaces["eth0"]["type"], "Ethernet")
        self.assertEqual(interfaces["enp3s0"]["type"], "Ethernet")
        self.assertEqual(interfaces["lo"]["type"], "Loopback")
        for name in ("wlan0", "eth0"):
            self.assertIn("incoming + outgoing", interfaces[name]["label"])


class LiveCaptureManagerTests(unittest.TestCase):
    def test_start_refused_without_authorization(self):
        with tempfile.TemporaryDirectory() as tmp:
            capture, created = make_capture(tmp)
            for bad in (False, None, "true", 1):
                with self.assertRaises(LiveCaptureError):
                    capture.start("lo", authorized=bad)
            self.assertNotIn("process", created)

    def test_start_refused_for_invalid_interface(self):
        with tempfile.TemporaryDirectory() as tmp:
            capture, created = make_capture(tmp)
            for bad in ("tailscale0", "wlan0; rm -rf /", "", "eth9"):
                with self.assertRaises(LiveCaptureError):
                    capture.start(bad, authorized=True)
            self.assertNotIn("process", created)

    def test_start_uses_safe_dumpcap_arguments(self):
        with tempfile.TemporaryDirectory() as tmp:
            capture, created = make_capture(tmp)
            status = capture.start("lo", authorized=True)
            command = created["command"]
            self.assertEqual(command[0], "/usr/bin/dumpcap")
            self.assertIn("-p", command)  # no promiscuous mode
            self.assertEqual(command[command.index("-i") + 1], "lo")
            self.assertEqual(command[command.index("-F") + 1], "pcap")
            self.assertEqual(command[command.index("-c") + 1], "5000")
            self.assertTrue(status["running"])
            self.assertEqual(status["interface"], "lo")
            self.assertGreater(status["statistics"]["packet_count"], 0)
            self.assertIn("LIVE", status["statistics"]["source_name"])
            capture.stop()

    def test_double_start_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            capture, _created = make_capture(tmp)
            capture.start("lo", authorized=True)
            with self.assertRaises(LiveCaptureError):
                capture.start("wlan0", authorized=True)
            capture.stop()

    def test_stop_terminates_and_returns_final_analysis(self):
        with tempfile.TemporaryDirectory() as tmp:
            capture, created = make_capture(tmp)
            capture.start("wlan0", authorized=True)
            status = capture.stop()
            self.assertTrue(created["process"].terminated)
            self.assertFalse(status["running"])
            self.assertGreater(status["statistics"]["packet_count"], 0)
            self.assertGreaterEqual(status["statistics"]["alert_count"], 6)
            self.assertIsNotNone(capture.last_analysis)

    def test_status_before_start_is_empty_not_crash(self):
        with tempfile.TemporaryDirectory() as tmp:
            capture, _created = make_capture(tmp)
            status = capture.status()
            self.assertFalse(status["running"])
            self.assertEqual(status["statistics"]["packet_count"], 0)

    def test_status_tolerates_partial_growing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            capture, _created = make_capture(
                tmp, fake=lambda cmd: FakeProcess(cmd, write_packets=False))
            capture.start("lo", authorized=True)
            path = Path(tmp) / "live-capture.pcap"
            demo = generate_demo_pcap()
            for chunk in (b"", demo[:10], demo[:24], demo[:40], demo[:-5]):
                path.write_bytes(chunk)
                status = capture.status()  # must never raise
                self.assertIn("statistics", status)
            capture.stop()

    def test_dumpcap_failure_gives_clear_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            capture, _created = make_capture(
                tmp, fake=lambda cmd: FakeProcess(cmd, fail=True))
            with self.assertRaises(LiveCaptureError) as ctx:
                capture.start("lo", authorized=True)
            self.assertIn("wireshark", str(ctx.exception))

    def test_auto_stop_after_time_cap(self):
        with tempfile.TemporaryDirectory() as tmp:
            now = [1000.0]
            capture, created = make_capture(tmp, clock=lambda: now[0])
            capture.start("lo", authorized=True)
            now[0] += 301  # beyond the 300-second cap
            status = capture.status()
            self.assertFalse(status["running"])
            self.assertTrue(created["process"].terminated)


class LiveDashboardTests(unittest.TestCase):
    def make_app(self, tmp):
        capture, _created = make_capture(tmp)
        return DashboardApp(live_capture=capture)

    def test_interfaces_endpoint_data(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = self.make_app(tmp)
            names = [i["name"] for i in app.live_interfaces()["interfaces"]]
            self.assertEqual(names, ["lo", "wlan0"])

    def test_start_requires_authorization_boolean(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = self.make_app(tmp)
            for payload in ({"interface": "lo"},
                            {"interface": "lo", "authorized": False},
                            {"interface": "lo", "authorized": "true"}):
                with self.assertRaises(LiveCaptureError):
                    app.live_start(payload)
            status = app.live_start({"interface": "lo", "authorized": True})
            self.assertTrue(status["running"])
            stopped = app.live_stop()
            self.assertFalse(stopped["running"])
            # Export works from the live analysis afterwards.
            body, _ctype, _name = app.export("json")
            self.assertIn("LIVE", body)

    def test_http_live_endpoints_enforce_authorization(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = self.make_app(tmp)
            server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(app))
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                with urllib.request.urlopen(
                        f"http://127.0.0.1:{port}/api/interfaces", timeout=5) as resp:
                    data = json.loads(resp.read())
                    self.assertEqual([i["name"] for i in data["interfaces"]],
                                     ["lo", "wlan0"])
                # No authorization -> 403, nothing captured.
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/live/start",
                    data=json.dumps({"interface": "lo"}).encode(),
                    headers={"Content-Type": "application/json"}, method="POST")
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(req, timeout=5)
                self.assertEqual(ctx.exception.code, 403)
                # Authorized start -> running, then stop.
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/live/start",
                    data=json.dumps({"interface": "lo", "authorized": True}).encode(),
                    headers={"Content-Type": "application/json"}, method="POST")
                with urllib.request.urlopen(req, timeout=5) as resp:
                    self.assertTrue(json.loads(resp.read())["running"])
                with urllib.request.urlopen(
                        f"http://127.0.0.1:{port}/api/live/status", timeout=5) as resp:
                    status = json.loads(resp.read())
                    self.assertTrue(status["live"]["running"])
                    self.assertGreater(status["statistics"]["packet_count"], 0)
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/live/stop",
                    data=b"", method="POST")
                with urllib.request.urlopen(req, timeout=5) as resp:
                    self.assertFalse(json.loads(resp.read())["running"])
                # Homepage carries the live panel.
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as resp:
                    page = resp.read().decode()
                    self.assertIn("Live capture", page)
                    self.assertIn("I own this network or have permission", page)
            finally:
                server.shutdown()
                server.server_close()


class LiveCliTests(unittest.TestCase):
    def test_cli_refuses_without_authorization_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            capture, created = make_capture(tmp)
            code = main(["live", "--interface", "lo", "--seconds", "1", "--no-db"],
                        live_capture=capture)
            self.assertEqual(code, 2)
            self.assertNotIn("process", created)

    def test_cli_validates_seconds(self):
        with tempfile.TemporaryDirectory() as tmp:
            capture, created = make_capture(tmp)
            for seconds in ("0", "301"):
                code = main(["live", "--interface", "lo", "--seconds", seconds,
                             "--i-am-authorized", "--no-db"], live_capture=capture)
                self.assertEqual(code, 2)
            self.assertNotIn("process", created)

    def test_cli_live_with_fake_dumpcap(self):
        with tempfile.TemporaryDirectory() as tmp:
            capture, created = make_capture(tmp)
            # Avoid really sleeping for the capture duration.
            import sentinelnet.cli as cli
            original_sleep = cli.time.sleep
            cli.time.sleep = lambda _s: None
            try:
                code = main(["live", "--interface", "lo", "--seconds", "1",
                             "--i-am-authorized", "--no-db"], live_capture=capture)
            finally:
                cli.time.sleep = original_sleep
            self.assertEqual(code, 0)
            self.assertTrue(created["process"].terminated)


if __name__ == "__main__":
    unittest.main()
