#!/usr/bin/env python3
"""
Attack dashboard for the gateway.

A tiny web page (Python standard library only - no Flask) that shows, live:
  - totals and a per-class breakdown of the flagged flows
  - the IPs currently isolated by the firewall, with their remaining time
  - the most recent alerts, each with the 'why' (top SHAP features) when the
    detector was run with --explain

It reads the two files the detector writes - gateway/alerts.csv and
gateway/blocked.json - so run the detector (ideally with --isolate) alongside it.

    .venv-gw/bin/python gateway/dashboard.py --port 8080
    # then open http://<gateway>:8080/  (add a NAT port-forward 8080->8080 to view from the host)

It tails alerts.csv incrementally, so a large file is read only once at start.
"""
import argparse
import json
import time
from collections import Counter, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
COLS = ["detected_at", "src_ip", "dst_ip", "dst_port", "proto", "service",
        "predicted", "src_pkts", "dst_pkts", "src_bytes", "dst_bytes", "duration", "why"]


class Aggregator:
    """Incrementally reads alerts.csv and keeps running stats + the latest rows."""

    def __init__(self, alert_path, recent=150):
        self.path = Path(alert_path)
        self.offset = 0
        self.by_class = Counter()
        self.by_ip = Counter()
        self.total = 0
        self.recent = deque(maxlen=recent)

    def poll(self):
        try:
            size = self.path.stat().st_size
        except FileNotFoundError:
            return
        if size < self.offset:  # file was truncated/rotated -> restart
            self.__init__(self.path, self.recent.maxlen)
        with open(self.path, encoding="utf-8", errors="replace") as f:
            f.seek(self.offset)
            for line in f:
                if not line.endswith("\n"):  # half-written last line; stop, read it next time
                    break
                self.offset += len(line.encode("utf-8", "replace"))
                row = line.rstrip("\n").split(",")
                if row and row[0] == "detected_at":
                    continue
                if len(row) == len(COLS) - 1:  # older file written without 'why'
                    row = row + [""]
                elif len(row) > len(COLS):  # 'why' contained commas -> re-join the tail
                    row = row[:len(COLS) - 1] + [",".join(row[len(COLS) - 1:])]
                if len(row) != len(COLS):
                    continue
                d = dict(zip(COLS, row))
                self.total += 1
                self.by_class[d["predicted"]] += 1
                self.by_ip[d["src_ip"]] += 1
                self.recent.append(d)

    def snapshot(self):
        return {
            "total": self.total,
            "by_class": self.by_class.most_common(),
            "top_ips": self.by_ip.most_common(8),
            "recent": list(self.recent)[-120:][::-1],  # newest first
        }


def read_blocked(path):
    p = Path(path)
    if not p.exists():
        return []
    try:
        state = json.loads(p.read_text())
    except json.JSONDecodeError:
        return []
    now = time.time()
    out = []
    for ip, info in state.items():
        out.append({"ip": ip, "remaining": max(0, round(info["expires_at"] - now))})
    return sorted(out, key=lambda r: -r["remaining"])


PAGE = """<!doctype html><html><head><meta charset="utf-8">
<title>IoT-IDS - attack dashboard</title>
<style>
 :root{--bg:#0f1420;--card:#192235;--line:#26324a;--txt:#e6edf7;--mut:#8aa0bd;--red:#ff5c6c;--grn:#49d18a}
 *{box-sizing:border-box} body{margin:0;background:var(--bg);color:var(--txt);
   font-family:system-ui,Segoe UI,Roboto,sans-serif}
 header{padding:14px 22px;border-bottom:1px solid var(--line);display:flex;
   align-items:baseline;gap:16px} h1{font-size:18px;margin:0;font-weight:650}
 #updated{color:var(--mut);font-size:12px;margin-left:auto}
 .wrap{display:grid;grid-template-columns:1.1fr 1fr;gap:16px;padding:16px 22px}
 .card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
 .card h2{font-size:12px;letter-spacing:.08em;text-transform:uppercase;color:var(--mut);
   margin:0 0 12px} .full{grid-column:1/3}
 .kpis{display:flex;gap:26px} .kpi .n{font-size:30px;font-weight:700} .kpi .l{color:var(--mut);font-size:12px}
 .bar{display:flex;align-items:center;gap:10px;margin:6px 0;font-size:13px}
 .bar .name{width:92px;color:var(--txt)} .bar .track{flex:1;background:#0d1626;border-radius:5px;height:16px;overflow:hidden}
 .bar .fill{height:100%;border-radius:5px} .bar .v{width:54px;text-align:right;color:var(--mut)}
 table{width:100%;border-collapse:collapse;font-size:12.5px} th,td{text-align:left;padding:5px 8px;border-bottom:1px solid var(--line)}
 th{color:var(--mut);font-weight:600} td.mono,th.mono{font-family:ui-monospace,Menlo,monospace}
 .badge{padding:1px 8px;border-radius:20px;font-size:11px;font-weight:600;color:#06101f}
 .blocked li{display:flex;justify-content:space-between;font-family:ui-monospace,monospace;
   padding:7px 0;border-bottom:1px solid var(--line)} .blocked .t{color:var(--red);font-weight:700}
 .empty{color:var(--mut);font-size:13px;padding:8px 0}
 td.why{color:var(--mut);font-family:ui-monospace,Menlo,monospace;font-size:11px;max-width:360px;
   white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
</style></head><body>
<header><h1>IoT-IDS &middot; attack dashboard</h1>
 <span id="sub" style="color:var(--mut);font-size:13px"></span><span id="updated"></span></header>
<div class="wrap">
 <div class="card"><h2>Flagged flows by class</h2><div id="classes"></div></div>
 <div class="card"><h2>Isolated now (firewall)</h2><ul id="blocked" class="blocked" style="margin:0;padding:0;list-style:none"></ul></div>
 <div class="card full"><h2>Recent alerts</h2>
  <table><thead><tr><th>time</th><th>class</th><th class="mono">source</th><th class="mono">target</th>
   <th>proto</th><th>pkts</th><th>bytes</th><th>why</th></tr></thead><tbody id="rows"></tbody></table></div>
</div>
<script>
const CLR={scanning:'#f5a623',password:'#ff5c6c',dos:'#b06bff',ddos:'#8a5cff',
 injection:'#ff8a3d',xss:'#ff5ca8',normal:'#49d18a',backdoor:'#36c5d8',
 ransomware:'#e23d50',mitm:'#d8c43d'};
const clr=k=>CLR[k]||'#6f87a8';
function fmt(ts){const d=new Date(parseFloat(ts)*1000);return d.toLocaleTimeString();}
function esc(s){return (s||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');}
async function tick(){
 let r; try{r=await (await fetch('/api/data')).json()}catch(e){return}
 document.getElementById('sub').textContent=r.total+' flagged flows total';
 document.getElementById('updated').textContent='updated '+new Date().toLocaleTimeString();
 const max=Math.max(1,...r.by_class.map(c=>c[1]));
 document.getElementById('classes').innerHTML=r.by_class.map(([k,v])=>
  `<div class="bar"><span class="name">${k}</span><span class="track">
   <span class="fill" style="width:${v/max*100}%;background:${clr(k)}"></span></span>
   <span class="v">${v.toLocaleString()}</span></div>`).join('')||'<div class="empty">no alerts yet</div>';
 const b=document.getElementById('blocked');
 b.innerHTML=r.blocked.length?r.blocked.map(x=>
  `<li><span>${x.ip}</span><span class="t">${x.remaining}s left</span></li>`).join('')
  :'<div class="empty">nothing isolated</div>';
 document.getElementById('rows').innerHTML=r.recent.map(a=>
  `<tr><td>${fmt(a.detected_at)}</td>
   <td><span class="badge" style="background:${clr(a.predicted)}">${a.predicted}</span></td>
   <td class="mono">${a.src_ip}</td><td class="mono">${a.dst_ip}:${a.dst_port}</td>
   <td>${a.proto}</td><td>${a.src_pkts}/${a.dst_pkts}</td><td>${a.src_bytes}/${a.dst_bytes}</td>
   <td class="why" title="${esc(a.why)}">${esc(a.why)}</td></tr>`).join('');
}
tick();setInterval(tick,2000);
</script></body></html>"""


def make_handler(agg, blocked_path):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass  # quiet

        def _send(self, body, ctype):
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path.startswith("/api/data"):
                agg.poll()
                data = agg.snapshot()
                data["blocked"] = read_blocked(blocked_path)
                self._send(json.dumps(data).encode(), "application/json")
            else:
                self._send(PAGE.encode(), "text/html; charset=utf-8")

    return H


def main():
    ap = argparse.ArgumentParser(description="IoT-IDS attack dashboard")
    ap.add_argument("--alert-log", default=str(HERE / "alerts.csv"))
    ap.add_argument("--blocked", default=str(HERE / "blocked.json"))
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8080)
    a = ap.parse_args()

    agg = Aggregator(a.alert_log)
    agg.poll()
    srv = ThreadingHTTPServer((a.host, a.port), make_handler(agg, a.blocked))
    print(f"[dashboard] http://{a.host}:{a.port}/  (alerts: {a.alert_log})")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[dashboard] stopped")


if __name__ == "__main__":
    main()
