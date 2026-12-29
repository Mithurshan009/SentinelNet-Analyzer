"""Localhost-only dashboard using http.server (no external assets).

The server binds to 127.0.0.1 only. Uploads arrive as base64 JSON, are capped
at 10 MB decoded, and must carry classic-PCAP magic bytes. Live capture is
delegated to dumpcap (see sentinelnet/live.py) and requires explicit
authorization confirmation; the dashboard itself never runs privileged.
All packet-derived strings are rendered with textContent in the browser
(never innerHTML), and the server sends strict security headers.
"""
from __future__ import annotations

import base64
import binascii
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from . import __version__
from .analyzer import Analysis, analyze
from .exporters import export_csv, export_html, export_json
from .generator import generate_demo_pcap
from .live import LiveCapture, LiveCaptureError
from .pcap import PCAP_MAGICS, PcapError, parse_pcap_bytes
from .storage import Storage

MAX_UPLOAD_BYTES = 10 * 1024 * 1024
DEFAULT_PORT = 8765

SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                               "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                               "frame-ancestors 'none'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


class DashboardApp:
    """Transport-independent application logic (unit-testable without HTTP)."""

    def __init__(self, db_path: str | Path | None = None,
                 live_capture: LiveCapture | None = None) -> None:
        self.db_path = db_path
        self.last: Analysis | None = None
        self.live = live_capture if live_capture is not None else LiveCapture()
        self._lock = threading.Lock()

    def _store(self, analysis: Analysis) -> dict[str, Any]:
        with self._lock:
            self.last = analysis
            run_id = None
            if self.db_path:
                with Storage(self.db_path) as store:
                    run_id = store.save_analysis(analysis)
            data = analysis.to_dict()
            data["run_id"] = run_id
            return data

    def load_demo(self) -> dict[str, Any]:
        data = generate_demo_pcap()
        return self._store(analyze(parse_pcap_bytes(data),
                                   "synthetic-demo.pcap (SYNTHETIC)"))

    def analyze_upload(self, payload: dict[str, Any]) -> dict[str, Any]:
        filename = str(payload.get("filename") or "upload.pcap")[:120]
        encoded = payload.get("data_base64")
        if not isinstance(encoded, str) or not encoded:
            raise ValueError("Missing data_base64 field.")
        if len(encoded) > (MAX_UPLOAD_BYTES * 4 // 3 + 1024):
            raise ValueError("Upload exceeds the 10 MB limit.")
        try:
            raw = base64.b64decode(encoded, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError("data_base64 is not valid base64.") from exc
        if len(raw) > MAX_UPLOAD_BYTES:
            raise ValueError("Upload exceeds the 10 MB limit.")
        if raw[:4] not in PCAP_MAGICS:
            raise ValueError("Not a classic PCAP file (bad magic bytes).")
        try:
            parsed = parse_pcap_bytes(raw)
        except PcapError as exc:
            raise ValueError(str(exc)) from exc
        return self._store(analyze(parsed, filename))

    # -- live capture -------------------------------------------------------
    def live_interfaces(self) -> dict[str, Any]:
        return {"interfaces": self.live.interfaces()}

    def live_start(self, payload: dict[str, Any]) -> dict[str, Any]:
        interface = str(payload.get("interface") or "")
        # Authorization must be the JSON boolean true, not a truthy string.
        authorized = payload.get("authorized") is True
        return self.live.start(interface, authorized)

    def live_status(self) -> dict[str, Any]:
        data = self.live.status()
        with self._lock:
            if self.live.last_analysis is not None:
                self.last = self.live.last_analysis
        return data

    def live_stop(self) -> dict[str, Any]:
        data = self.live.stop()
        analysis = self.live.last_analysis
        if analysis is not None:
            with self._lock:
                self.last = analysis
                if self.db_path:
                    with Storage(self.db_path) as store:
                        data["run_id"] = store.save_analysis(analysis)
        return data

    def export(self, fmt: str) -> tuple[str, str, str]:
        """Return (body, content_type, filename) for the last analysis."""
        with self._lock:
            analysis = self.last
        if analysis is None:
            raise LookupError("No analysis yet. Load the demo or upload a PCAP first.")
        if fmt == "json":
            return export_json(analysis), "application/json", "sentinelnet-report.json"
        if fmt == "csv":
            return export_csv(analysis), "text/csv", "sentinelnet-packets.csv"
        if fmt == "html":
            return export_html(analysis), "text/html; charset=utf-8", "sentinelnet-report.html"
        raise ValueError("format must be json, csv or html")


def make_handler(app: DashboardApp) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = f"SentinelNet/{__version__}"

        def log_message(self, fmt: str, *args: Any) -> None:  # keep console clean
            pass

        def _send(self, status: int, body: bytes, content_type: str,
                  extra: dict[str, str] | None = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            for key, value in SECURITY_HEADERS.items():
                self.send_header(key, value)
            for key, value in (extra or {}).items():
                self.send_header(key, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _json(self, status: int, data: Any) -> None:
            self._send(status, json.dumps(data).encode(), "application/json")

        def do_GET(self) -> None:  # noqa: N802 (http.server API)
            parsed = urlparse(self.path)
            if parsed.path == "/":
                self._send(200, INDEX_HTML.encode(), "text/html; charset=utf-8")
            elif parsed.path == "/api/health":
                self._json(200, {"status": "ok", "tool": "SentinelNet Analyzer",
                                 "version": __version__, "bind": "127.0.0.1 only"})
            elif parsed.path == "/api/interfaces":
                self._json(200, app.live_interfaces())
            elif parsed.path == "/api/live/status":
                try:
                    self._json(200, app.live_status())
                except LiveCaptureError as exc:
                    self._json(exc.http_status, {"error": str(exc)})
            elif parsed.path == "/api/export":
                fmt = (parse_qs(parsed.query).get("format") or ["json"])[0].lower()
                try:
                    body, content_type, filename = app.export(fmt)
                except LookupError as exc:
                    self._json(409, {"error": str(exc)})
                    return
                except ValueError as exc:
                    self._json(400, {"error": str(exc)})
                    return
                self._send(200, body.encode(), content_type,
                           {"Content-Disposition": f'attachment; filename="{filename}"'})
            else:
                self._json(404, {"error": "Not found"})

        def do_HEAD(self) -> None:  # noqa: N802
            self.do_GET()

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_UPLOAD_BYTES * 2:
                self._json(413, {"error": "Request body too large."})
                return
            raw = self.rfile.read(length) if length else b""
            try:
                if parsed.path == "/api/demo":
                    self._json(200, app.load_demo())
                elif parsed.path == "/api/analyze":
                    payload = json.loads(raw.decode("utf-8") or "{}")
                    if not isinstance(payload, dict):
                        raise ValueError("JSON object expected.")
                    self._json(200, app.analyze_upload(payload))
                elif parsed.path == "/api/live/start":
                    payload = json.loads(raw.decode("utf-8") or "{}")
                    if not isinstance(payload, dict):
                        raise ValueError("JSON object expected.")
                    self._json(200, app.live_start(payload))
                elif parsed.path == "/api/live/stop":
                    self._json(200, app.live_stop())
                else:
                    self._json(404, {"error": "Not found"})
            except LiveCaptureError as exc:
                self._json(exc.http_status, {"error": str(exc)})
            except ValueError as exc:
                self._json(400, {"error": str(exc)})
            except Exception as exc:  # never leak a stack trace to the browser
                self._json(500, {"error": f"Internal error: {type(exc).__name__}"})

    return Handler


def serve(port: int = DEFAULT_PORT, db_path: str | Path | None = "data/sentinelnet.db") -> None:
    """Serve the dashboard on 127.0.0.1 only (never on a network interface)."""
    app = DashboardApp(db_path=db_path)
    server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(app))
    print(f"SentinelNet Analyzer dashboard: http://127.0.0.1:{port}/  (Ctrl+C to stop)")
    print("Localhost only. Analyze captures you have permission to inspect.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()


INDEX_HTML = r"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SentinelNet Analyzer</title>
<style>
:root{--bg:#0b1220;--panel:#111a2e;--line:#26324a;--text:#e6edf3;--muted:#8b9bb4;
--accent:#4cc9f0;--high:#ff7847;--medium:#ffb020;--low:#4cc9f0;--critical:#ff4d6d}
*{box-sizing:border-box}body{margin:0;font-family:system-ui,Segoe UI,sans-serif;background:var(--bg);color:var(--text)}
header{display:flex;flex-wrap:wrap;gap:1rem;align-items:center;justify-content:space-between;
padding:1rem 1.5rem;border-bottom:1px solid var(--line);background:#0e1730}
h1{margin:0;font-size:1.4rem}h1 span{color:var(--accent)}.sub{color:var(--muted);font-size:.85rem}
main{padding:1.5rem;max-width:1300px;margin:auto}
button,.filebtn{background:#173a5e;color:var(--text);border:1px solid var(--accent);
border-radius:.5rem;padding:.55rem 1rem;cursor:pointer;font-size:.95rem}
button:hover,.filebtn:hover{background:#1d4a78}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:1rem;margin:1rem 0}
.card{background:var(--panel);border:1px solid var(--line);border-radius:.8rem;padding:1rem}
.card .num{font-size:1.9rem;font-weight:700;color:var(--accent)}
.card .label{color:var(--muted);font-size:.85rem;text-transform:uppercase;letter-spacing:.05em}
section{background:var(--panel);border:1px solid var(--line);border-radius:.8rem;padding:1rem;margin:1rem 0}
table{width:100%;border-collapse:collapse;font-size:.9rem}
th,td{border-bottom:1px solid var(--line);padding:.45rem .55rem;text-align:left;vertical-align:top}
th{color:var(--muted);text-transform:uppercase;font-size:.75rem;letter-spacing:.05em}
.sev{color:#111;font-weight:700;padding:.12rem .55rem;border-radius:1rem;font-size:.78rem}
.bar-row{display:grid;grid-template-columns:110px 1fr 60px;gap:.7rem;align-items:center;margin:.35rem 0}
.bar{height:16px;background:#1b2a47;border-radius:4px}.bar>i{display:block;height:100%;
background:linear-gradient(90deg,#4361ee,var(--accent));border-radius:4px}
.filters{display:flex;flex-wrap:wrap;gap:.7rem;margin:.7rem 0}
input,select{background:#0e1730;color:var(--text);border:1px solid var(--line);
border-radius:.45rem;padding:.5rem}
#status{color:var(--medium);min-height:1.2em}.scroll{overflow:auto;max-height:480px}
.live{border-color:var(--high)}.live h2{margin-top:0}
.live .row{display:flex;flex-wrap:wrap;gap:.7rem;align-items:center;margin:.6rem 0}
.live label{color:var(--text);font-size:.95rem}
#liveStatus{color:var(--accent);min-height:1.2em;font-weight:600}
button:disabled{opacity:.45;cursor:not-allowed}
button.active{background:var(--accent);color:#0b1220;font-weight:700}
#alertCount{margin:.4rem 0}
.dot{display:inline-block;width:.65rem;height:.65rem;border-radius:50%;background:#5a6b85}
.dot.on{background:#ff4d6d;box-shadow:0 0 8px #ff4d6d}
footer{color:var(--muted);text-align:center;padding:1.5rem;font-size:.85rem}
</style></head><body>
<header>
<div><h1>Sentinel<span>Net</span> Analyzer</h1>
<div class="sub">Offline + live (authorized) PCAP analysis · metadata only, no payloads stored · localhost only</div></div>
<div>
<button id="demoBtn" type="button">Load synthetic demo</button>
<label class="filebtn" for="fileInput">Upload PCAP (max 10 MB)</label>
<input id="fileInput" type="file" accept=".pcap,.cap" hidden>
<button data-export="json" type="button">Export JSON</button>
<button data-export="csv" type="button">Export CSV</button>
<button data-export="html" type="button">Export HTML report</button>
</div></header>
<main>
<p id="status">Load the synthetic demo, upload a PCAP, or start an authorized live capture.</p>
<section class="live"><h2><span class="dot" id="liveDot"></span> Live capture
<span class="sub">(your own network only · no promiscuous mode · max 5,000 packets / 5 minutes)</span></h2>
<div class="row">
<label for="liveIface">Interface</label>
<select id="liveIface"></select>
<label><input type="checkbox" id="liveAuth">
I own this network or have permission to capture on it</label>
</div>
<div class="row">
<button id="liveStart" type="button">Start live capture</button>
<button id="liveStop" type="button" disabled>Stop</button>
<span id="liveStatus">Live capture is off. Numbers update in real time while it runs.</span>
</div>
<p class="sub">Pick any interface of this computer — Wi-Fi (wlan0), Ethernet, or loopback (lo).
Capture shows this computer's <strong>incoming + outgoing</strong> traffic on the selected
interface. It runs through dumpcap without sudo (wireshark group). Only metadata is
analyzed and stored — payloads and credentials are never kept. HTTPS content stays encrypted;
you will see addresses, ports, timing and sizes.</p>
</section>
<div class="cards" id="cards"></div>
<section><h2>Protocol breakdown</h2><div id="protocols"></div></section>
<section><h2>Security alerts <span class="sub">(heuristics for human review, not proof of attack)</span></h2>
<p id="alertCount" class="sub">Showing all 0 alerts (scroll inside the table)</p>
<div class="filters" role="group" aria-label="Filter alerts by severity">
<button type="button" data-sev-filter="all" class="active" aria-pressed="true">All</button>
<button type="button" data-sev-filter="high" aria-pressed="false">High</button>
<button type="button" data-sev-filter="medium" aria-pressed="false">Medium</button>
<button type="button" data-sev-filter="low" aria-pressed="false">Low</button>
</div>
<div class="scroll"><table id="alerts"><thead><tr><th>Severity</th><th>Alert</th><th>Flow</th>
<th>Count</th><th>Evidence</th><th>Recommendation</th></tr></thead><tbody></tbody></table></div></section>
<section><h2>Top talkers</h2><table id="talkers"><thead><tr><th>IP</th><th>Packets</th><th>Bytes</th></tr></thead><tbody></tbody></table></section>
<section><h2>Packets</h2>
<div class="filters">
<select id="fProto"><option value="">All protocols</option></select>
<input id="fIp" placeholder="Filter by IP" size="18">
<input id="fPort" placeholder="Filter by port" size="14" inputmode="numeric">
<input id="fText" placeholder="Search summary" size="22">
</div>
<div class="scroll"><table id="packets"><thead><tr><th>#</th><th>Protocol</th><th>Source</th>
<th>Destination</th><th>Bytes</th><th>Summary</th></tr></thead><tbody></tbody></table></div>
</section>
</main>
<footer>SentinelNet Analyzer · Developed by Mithurshan Uthayakumar · Authorized use only —
analyze captures from networks you own or have written permission to test.</footer>
<script>
"use strict";
let DATA=null;
const $=id=>document.getElementById(id);
function cell(text){const td=document.createElement("td");td.textContent=String(text??"");return td;}
function setStatus(t){$("status").textContent=t;}
async function postJson(url,body){
  const r=await fetch(url,{method:"POST",headers:{"Content-Type":"application/json"},
    body:body?JSON.stringify(body):null});
  const data=await r.json();
  if(!r.ok) throw new Error(data.error||("HTTP "+r.status));
  return data;
}
function render(data){
  DATA=data;const s=data.statistics;
  setStatus("Analyzed "+s.source_name+" — "+s.packet_count+" packets, "+s.alert_count+" alerts.");
  const cards=[["Packets",s.packet_count],["Bytes",s.total_bytes],
    ["Duration (s)",s.duration_seconds],["Alerts",s.alert_count],
    ["Malformed skipped",s.parse.skipped_malformed]];
  $("cards").replaceChildren(...cards.map(([label,num])=>{
    const d=document.createElement("div");d.className="card";
    const n=document.createElement("div");n.className="num";n.textContent=num;
    const l=document.createElement("div");l.className="label";l.textContent=label;
    d.append(n,l);return d;}));
  const max=Math.max(1,...Object.values(s.protocols));
  $("protocols").replaceChildren(...Object.entries(s.protocols).map(([name,count])=>{
    const row=document.createElement("div");row.className="bar-row";
    const a=document.createElement("span");a.textContent=name;
    const bar=document.createElement("div");bar.className="bar";
    const fill=document.createElement("i");fill.style.width=(100*count/max)+"%";bar.append(fill);
    const c=document.createElement("span");c.textContent=count;
    row.append(a,bar,c);return row;}));
  renderAlerts();
  document.querySelector("#talkers tbody").replaceChildren(...s.top_talkers.map(t=>{
    const tr=document.createElement("tr");tr.append(cell(t.ip),cell(t.packets),cell(t.bytes));return tr;}));
  const sel=$("fProto");const current=sel.value;
  sel.replaceChildren(new Option("All protocols",""),
    ...Object.keys(s.protocols).map(p=>new Option(p,p)));
  sel.value=current;renderPackets();
}
let alertSeverityFilter="all";
function renderAlerts(){
  if(!DATA)return;
  const sevColor={critical:"var(--critical)",high:"var(--high)",medium:"var(--medium)",low:"var(--low)"};
  const all=DATA.alerts||[];
  const shown=alertSeverityFilter==="all"?all:
    all.filter(a=>a.severity===alertSeverityFilter);
  $("alertCount").textContent=alertSeverityFilter==="all"?
    "Showing all "+all.length+" alerts (scroll inside the table)":
    "Showing "+shown.length+" of "+all.length+" alerts (severity: "+
      alertSeverityFilter+"; scroll inside the table)";
  const frag=document.createDocumentFragment();
  if(!shown.length){
    const tr=document.createElement("tr");
    const td=cell(all.length?"No alerts at this severity.":"No alerts.");
    td.colSpan=6;tr.append(td);frag.append(tr);
  }
  shown.forEach(a=>{
    const tr=document.createElement("tr");
    const sev=cell("");const badge=document.createElement("span");badge.className="sev";
    badge.style.background=sevColor[a.severity]||"#888";badge.textContent=a.severity.toUpperCase();
    sev.append(badge);
    tr.append(sev,cell(a.title),cell(a.src_ip+" -> "+a.dst_ip),cell(a.count),
      cell(a.evidence),cell(a.recommendation));frag.append(tr);});
  document.querySelector("#alerts tbody").replaceChildren(frag);
}
document.querySelectorAll("[data-sev-filter]").forEach(btn=>
  btn.addEventListener("click",()=>{
    alertSeverityFilter=btn.dataset.sevFilter;
    document.querySelectorAll("[data-sev-filter]").forEach(b=>{
      const active=b===btn;b.classList.toggle("active",active);
      b.setAttribute("aria-pressed",String(active));});
    renderAlerts();}));
function renderPackets(){
  if(!DATA)return;
  const proto=$("fProto").value,ip=$("fIp").value.trim(),
        port=$("fPort").value.trim(),text=$("fText").value.trim().toLowerCase();
  const rows=DATA.packets.filter(p=>
    (!proto||p.display_protocol===proto||p.protocol===proto)&&
    (!ip||p.src_ip.includes(ip)||p.dst_ip.includes(ip))&&
    (!port||String(p.src_port)===port||String(p.dst_port)===port)&&
    (!text||p.summary.toLowerCase().includes(text))).slice(0,500);
  document.querySelector("#packets tbody").replaceChildren(...rows.map(p=>{
    const tr=document.createElement("tr");
    tr.append(cell(p.number),cell(p.display_protocol),
      cell(p.src_ip+":"+(p.src_port??"-")),cell(p.dst_ip+":"+(p.dst_port??"-")),
      cell(p.original_length),cell(p.summary));return tr;}));
}
["fProto","fIp","fPort","fText"].forEach(id=>$(id).addEventListener("input",renderPackets));
$("demoBtn").addEventListener("click",async()=>{
  setStatus("Generating synthetic demo...");try{render(await postJson("/api/demo"));}
  catch(e){setStatus("Error: "+e.message);}});
$("fileInput").addEventListener("change",ev=>{
  const file=ev.target.files[0];if(!file)return;
  if(file.size>10*1024*1024){setStatus("Error: file exceeds 10 MB.");return;}
  const reader=new FileReader();
  reader.onload=async()=>{
    const b64=String(reader.result).split(",",2)[1];
    setStatus("Analyzing "+file.name+"...");
    try{render(await postJson("/api/analyze",{filename:file.name,data_base64:b64}));}
    catch(e){setStatus("Error: "+e.message);}};
  reader.readAsDataURL(file);});
document.querySelectorAll("[data-export]").forEach(btn=>
  btn.addEventListener("click",()=>{window.location="/api/export?format="+btn.dataset.export;}));

// ---- Live capture ----
let liveTimer=null;
async function getJson(url){
  const r=await fetch(url);const data=await r.json();
  if(!r.ok) throw new Error(data.error||("HTTP "+r.status));
  return data;
}
function setLiveUi(running,text){
  $("liveStart").disabled=running;$("liveStop").disabled=!running;
  $("liveDot").className="dot"+(running?" on":"");
  if(text)$("liveStatus").textContent=text;
}
function showLive(data){
  render(data);
  const live=data.live||{};
  setLiveUi(Boolean(live.running),
    (live.running?"● LIVE on ":"Stopped · ")+(live.interface||"")+
    " · "+(live.elapsed_seconds??0)+"s · "+(live.packet_count??0)+" packets captured");
}
async function pollLive(){
  try{
    const data=await getJson("/api/live/status");showLive(data);
    if(!data.live||!data.live.running) stopPolling();
  }catch(e){stopPolling();setLiveUi(false,"Live error: "+e.message);}
}
function stopPolling(){if(liveTimer){clearInterval(liveTimer);liveTimer=null;}}
async function loadInterfaces(){
  try{
    const data=await getJson("/api/interfaces");
    $("liveIface").replaceChildren(...data.interfaces.map(i=>new Option(i.label,i.name)));
    if(!data.interfaces.length)
      setLiveUi(false,"No capturable interfaces found on this machine.");
  }catch(e){setLiveUi(false,"Could not list interfaces: "+e.message);}
}
$("liveStart").addEventListener("click",async()=>{
  if(!$("liveAuth").checked){
    setLiveUi(false,"Please tick the authorization box first — only capture on networks you own or have permission for.");
    return;}
  setLiveUi(true,"Starting live capture...");
  try{
    const data=await postJson("/api/live/start",
      {interface:$("liveIface").value,authorized:true});
    showLive(data);stopPolling();liveTimer=setInterval(pollLive,1500);
  }catch(e){setLiveUi(false,"Live error: "+e.message);}
});
$("liveStop").addEventListener("click",async()=>{
  stopPolling();
  try{showLive(await postJson("/api/live/stop"));}
  catch(e){setLiveUi(false,"Live error: "+e.message);}
});
loadInterfaces();
</script></body></html>
"""
