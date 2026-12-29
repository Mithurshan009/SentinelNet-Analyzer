"""Live packet capture via dumpcap, for networks you are authorized to inspect.

Security design:
- Capture is delegated to Wireshark's ``dumpcap`` helper, which on Kali holds
  the cap_net_admin/cap_net_raw file capabilities and is usable by members of
  the ``wireshark`` group. SentinelNet itself never runs as root and never
  opens raw sockets, so the dashboard and CLI stay unprivileged.
- Promiscuous mode is explicitly disabled (``dumpcap -p``): we capture this
  machine's own traffic plus broadcast/multicast, not other hosts' unicast.
- Capture refuses to start unless the caller confirms authorization, the
  interface is validated against the local interface list, and the dumpcap
  command is built as an argument list (never a shell string).
- Hard caps: 5,000 packets and 300 seconds, whichever comes first.
- Only packet metadata is kept: the capture file is parsed by the same
  metadata-only parser as offline files, so payloads and credentials are
  never stored in the analysis, the database, or reports.

Note on ``-F pcap``: dumpcap writes PCAPNG by default; SentinelNet's parser
reads classic PCAP, so we ask dumpcap for the classic format explicitly.
"""
from __future__ import annotations

import os
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Callable

from .analyzer import Analysis, analyze
from .models import ParseResult
from .pcap import PcapError, parse_pcap_bytes

MAX_LIVE_PACKETS = 5000
MAX_LIVE_SECONDS = 300
DEFAULT_CAPTURE_PATH = Path("data/live-capture.pcap")

# Virtual tunnel / overlay interfaces are excluded from the picker: capturing
# on them is rarely what a student means, and some (e.g. Tailscale) carry
# other people's overlay traffic. Physical interfaces and loopback remain.
EXCLUDED_PREFIXES = (
    "tailscale", "tun", "tap", "wg", "zt", "ham", "ppp",
    "docker", "veth", "virbr", "br-",
)

AUTHORIZATION_MESSAGE = (
    "Live capture refused: confirm that you own this network or have "
    "permission to capture on it first."
)
PERMISSION_HINT = (
    "dumpcap could not capture. On Kali, make sure your user is in the "
    "'wireshark' group (then log out and back in) and that dumpcap has its "
    "capture capabilities; no sudo is needed or used."
)


class LiveCaptureError(ValueError):
    """Live-capture problem with a user-facing message and HTTP status."""

    def __init__(self, message: str, http_status: int = 400) -> None:
        super().__init__(message)
        self.http_status = http_status


def _system_interface_names() -> list[str]:
    sys_net = Path("/sys/class/net")
    try:
        names = sorted(p.name for p in sys_net.iterdir())
        if names:
            return names
    except OSError:
        pass
    try:
        return sorted(name for _index, name in socket.if_nameindex())
    except OSError:
        return []


def interface_type(name: str) -> str:
    """Friendly type for an interface name: Wi-Fi, Ethernet, or Loopback."""
    lowered = name.lower()
    if lowered == "lo":
        return "Loopback"
    if lowered.startswith(("wlan", "wlp", "wlx", "wifi", "ath", "ra")):
        return "Wi-Fi"
    if lowered.startswith(("eth", "en", "em", "eno", "enp", "ens", "usb")):
        return "Ethernet"
    return "Network"


def list_interfaces(names: list[str] | None = None) -> list[dict[str, Any]]:
    """Capturable interfaces: loopback + physical, tunnels excluded.

    Includes every physical interface of this computer — Wi-Fi (wlan0),
    Ethernet (eth0/enp...), and loopback (lo). Capturing on an interface
    shows this computer's incoming + outgoing traffic on that interface.
    """
    candidates = _system_interface_names() if names is None else list(names)
    interfaces: list[dict[str, Any]] = []
    for name in candidates:
        if not name or name.lower().startswith(EXCLUDED_PREFIXES):
            continue
        loopback = name == "lo"
        kind = interface_type(name)
        label = (f"{name} (loopback — this machine only)" if loopback
                 else f"{name} ({kind} — incoming + outgoing)")
        interfaces.append({
            "name": name,
            "loopback": loopback,
            "type": kind,
            "label": label,
        })
    # Loopback first: it is the safest choice for a first live test.
    interfaces.sort(key=lambda item: (not item["loopback"], item["name"]))
    return interfaces


def find_dumpcap() -> str | None:
    found = shutil.which("dumpcap")
    if found:
        return found
    candidate = "/usr/bin/dumpcap"
    return candidate if os.access(candidate, os.X_OK) else None


class LiveCapture:
    """Owns at most one dumpcap subprocess and its growing capture file."""

    def __init__(
        self,
        capture_path: str | Path = DEFAULT_CAPTURE_PATH,
        dumpcap_path: str | None = None,
        interfaces_provider: Callable[[], list[dict[str, Any]]] = list_interfaces,
        popen_factory: Callable[..., Any] = subprocess.Popen,
        clock: Callable[[], float] = time.monotonic,
        max_packets: int = MAX_LIVE_PACKETS,
        max_seconds: float = MAX_LIVE_SECONDS,
    ) -> None:
        self.capture_path = Path(capture_path)
        self._dumpcap_path = dumpcap_path
        self._interfaces_provider = interfaces_provider
        self._popen = popen_factory
        self._clock = clock
        self.max_packets = max_packets
        self.max_seconds = max_seconds
        self._lock = threading.RLock()
        self._process: Any = None
        self._interface: str | None = None
        self._started_at: float | None = None
        self._final_elapsed: float = 0.0
        self.last_analysis: Analysis | None = None

    # -- state helpers -----------------------------------------------------
    def _is_running_locked(self) -> bool:
        return self._process is not None and self._process.poll() is None

    def _elapsed_locked(self) -> float:
        if self._started_at is None:
            return 0.0
        if self._is_running_locked():
            return max(0.0, self._clock() - self._started_at)
        return self._final_elapsed

    def _terminate_locked(self) -> None:
        process = self._process
        if process is None:
            return
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
        if self._started_at is not None:
            self._final_elapsed = max(0.0, self._clock() - self._started_at)

    # -- public API --------------------------------------------------------
    def interfaces(self) -> list[dict[str, Any]]:
        return self._interfaces_provider()

    def start(self, interface: str, authorized: bool) -> dict[str, Any]:
        with self._lock:
            if authorized is not True:
                raise LiveCaptureError(AUTHORIZATION_MESSAGE, http_status=403)
            allowed = {item["name"] for item in self._interfaces_provider()}
            if interface not in allowed:
                raise LiveCaptureError(
                    f"Interface '{interface}' is not available for capture. "
                    f"Choose one of: {', '.join(sorted(allowed)) or 'none found'}.")
            if self._is_running_locked():
                raise LiveCaptureError(
                    f"Live capture is already running on {self._interface}. "
                    "Stop it before starting another.", http_status=409)
            dumpcap = self._dumpcap_path or find_dumpcap()
            if not dumpcap:
                raise LiveCaptureError(
                    "dumpcap was not found. Install Wireshark's dumpcap "
                    "(on Kali it is preinstalled) — SentinelNet does not "
                    "capture without it and never needs sudo.", http_status=503)
            self.capture_path.parent.mkdir(parents=True, exist_ok=True)
            # Our own generated capture file: remove the previous run so the
            # dashboard never shows stale packets as if they were live.
            self.capture_path.unlink(missing_ok=True)
            command = [dumpcap, "-i", interface, "-p", "-F", "pcap",
                       "-w", str(self.capture_path),
                       "-c", str(self.max_packets), "-q"]
            try:
                process = self._popen(command, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE, text=True)
            except OSError as exc:
                raise LiveCaptureError(
                    f"Could not start dumpcap: {exc}. {PERMISSION_HINT}",
                    http_status=503) from exc
            self._process = process
            self._interface = interface
            self._started_at = self._clock()
            self._final_elapsed = 0.0
            self.last_analysis = None
            # Give dumpcap a moment to fail fast (bad permissions, busy
            # interface) so the user gets the real error immediately.
            time.sleep(0.3)
            if process.poll() is not None:
                stderr = ""
                try:
                    _out, stderr = process.communicate(timeout=2)
                except Exception:
                    pass
                detail = (stderr or "").strip().splitlines()
                message = detail[-1] if detail else "dumpcap exited immediately."
                self._final_elapsed = max(0.0, self._clock() - self._started_at)
                raise LiveCaptureError(f"{message} {PERMISSION_HINT}",
                                       http_status=503)
            return self._status_locked()

    def stop(self) -> dict[str, Any]:
        with self._lock:
            self._terminate_locked()
            return self._status_locked()

    def status(self) -> dict[str, Any]:
        with self._lock:
            return self._status_locked()

    def _status_locked(self) -> dict[str, Any]:
        running = self._is_running_locked()
        if running and self._elapsed_locked() >= self.max_seconds:
            # Hard time cap, enforced on every status check.
            self._terminate_locked()
            running = False
        analysis = self._analyze_capture_file_locked()
        self.last_analysis = analysis
        data = analysis.to_dict()
        elapsed = round(self._elapsed_locked(), 1)
        data["live"] = {
            "running": running,
            "interface": self._interface,
            "elapsed_seconds": elapsed,
            "packet_count": data["statistics"]["packet_count"],
            "max_packets": self.max_packets,
            "max_seconds": self.max_seconds,
            "capture_file": str(self.capture_path),
            "promiscuous": False,
        }
        # Flat mirrors for simple clients/tests.
        data["running"] = running
        data["interface"] = self._interface
        data["elapsed_seconds"] = elapsed
        return data

    def _analyze_capture_file_locked(self) -> Analysis:
        source = (f"LIVE capture on {self._interface} (authorized, metadata only)"
                  if self._interface else "live capture (not started)")
        try:
            raw = self.capture_path.read_bytes()
        except OSError:
            raw = b""
        if len(raw) < 24:
            # dumpcap has not written the global header yet.
            return analyze(ParseResult(), source)
        try:
            parsed = parse_pcap_bytes(raw)
        except PcapError:
            # A growing file can end mid-record; the parser counts truncated
            # records, but a partial global header lands here. Never crash.
            return analyze(ParseResult(), source)
        return analyze(parsed, source)
