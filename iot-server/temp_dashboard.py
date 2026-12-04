#!/usr/bin/env python3
"""
Temperature & humidity dashboard for the legitimate IoT server.

Subscribes to the real MQTT broker (via the already-installed `mosquitto_sub`,
so no pip packages are needed) and serves a live web page showing the latest
temperature and humidity readings from the ESP32, a device online/offline
badge, and a short history chart for each metric.

This is the *legitimate telemetry* side of the lab, kept completely separate
from the attack dashboard on the gateway. The ESP32 (or the simulator) publishes
to  home/sensor/esp32/temp  and  home/sensor/esp32/humidity  on this broker;
this program displays them.

Run:
    python3 temp_dashboard.py
Then open http://<server-ip>:8081/  (or via a NAT port-forward from the host).
"""

import json
import subprocess
import threading
import time
from collections import deque
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
BROKER_HOST = "localhost"          # the broker runs on this same VM
SUB_TOPIC = "home/sensor/esp32/#"  # wildcard: catch temp, humidity, future metrics
TEMP_TOPIC = "home/sensor/esp32/temp"
HUM_TOPIC = "home/sensor/esp32/humidity"
HTTP_PORT = 8081
STALE_SECONDS = 15                 # no message for this long -> device "offline"
HISTORY_LEN = 120                  # points kept per chart (~ last few minutes)

# ---------------------------------------------------------------------------
# Shared state (written by the MQTT thread, read by the HTTP handler)
# ---------------------------------------------------------------------------
_lock = threading.Lock()
_latest = {}                          # topic -> {"value": float|str, "ts": epoch}
_history = deque(maxlen=HISTORY_LEN)       # {"t": epoch, "v": float} for temp
_history_hum = deque(maxlen=HISTORY_LEN)   # {"t": epoch, "v": float} for humidity


def _record(topic, payload):
    """Store one incoming message."""
    ts = time.time()
    # try to interpret the payload as a number; keep the raw string otherwise
    try:
        value = float(payload)
    except ValueError:
        value = payload
    with _lock:
        _latest[topic] = {"value": value, "ts": ts}
        if isinstance(value, float):
            if topic == TEMP_TOPIC:
                _history.append({"t": ts, "v": value})
            elif topic == HUM_TOPIC:
                _history_hum.append({"t": ts, "v": value})


# ---------------------------------------------------------------------------
# MQTT ingestion: run `mosquitto_sub -v` and parse its output.
# Auto-restarts if the subscriber process ever exits.
# ---------------------------------------------------------------------------
def mqtt_loop():
    cmd = ["mosquitto_sub", "-h", BROKER_HOST, "-t", SUB_TOPIC, "-v"]
    while True:
        try:
            proc = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                text=True, bufsize=1,
            )
            for line in proc.stdout:
                line = line.strip()
                if not line:
                    continue
                # `-v` output is: "<topic> <payload>"
                parts = line.split(" ", 1)
                if len(parts) != 2:
                    continue
                topic, payload = parts[0], parts[1]
                _record(topic, payload)
        except FileNotFoundError:
            print("ERROR: mosquitto_sub not found. Install mosquitto-clients.")
            return
        except Exception as exc:  # pragma: no cover
            print("mqtt_loop error:", exc)
        # if we get here the subscriber died; wait and respawn
        time.sleep(2)


# ---------------------------------------------------------------------------
# Snapshot for the JSON API
# ---------------------------------------------------------------------------
def _reading(entry, now):
    """Format one latest-value entry for the API, or None."""
    if not entry:
        return None
    return {
        "value": entry["value"],
        "ts": entry["ts"],
        "age": round(now - entry["ts"], 1),
        "time": datetime.fromtimestamp(entry["ts"]).strftime("%H:%M:%S"),
    }


def snapshot():
    now = time.time()
    with _lock:
        latest = {t: dict(v) for t, v in _latest.items()}
        history = list(_history)
        history_hum = list(_history_hum)

    temp = latest.get(TEMP_TOPIC)
    hum = latest.get(HUM_TOPIC)
    # the device is "online" if either metric was seen recently
    last_ts = max([e["ts"] for e in (temp, hum) if e], default=0)
    online = bool(last_ts) and (now - last_ts <= STALE_SECONDS)

    return {
        "now": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "online": online,
        "stale_seconds": STALE_SECONDS,
        "temp": _reading(temp, now),
        "hum": _reading(hum, now),
        "history": [
            {"t": p["t"], "v": p["v"],
             "time": datetime.fromtimestamp(p["t"]).strftime("%H:%M:%S")}
            for p in history
        ],
        "history_hum": [
            {"t": p["t"], "v": p["v"],
             "time": datetime.fromtimestamp(p["t"]).strftime("%H:%M:%S")}
            for p in history_hum
        ],
        "topics": {
            t: {
                "value": v["value"],
                "time": datetime.fromtimestamp(v["ts"]).strftime("%H:%M:%S"),
                "age": round(now - v["ts"], 1),
            }
            for t, v in latest.items()
        },
    }


# ---------------------------------------------------------------------------
# Web page
# ---------------------------------------------------------------------------
PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>IoT Server — Temperature &amp; Humidity</title>
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
         background: #0d1117; color: #e6edf3; }
  header { padding: 18px 24px; border-bottom: 1px solid #21262d;
           display: flex; align-items: center; justify-content: space-between; }
  header h1 { font-size: 16px; font-weight: 600; margin: 0; letter-spacing: .3px; }
  header .meta { font-size: 12px; color: #8b949e; }
  .wrap { max-width: 860px; margin: 0 auto; padding: 24px; }
  .grid { display: grid; grid-template-columns: 260px 1fr; gap: 18px; }
  .grid + .grid { margin-top: 18px; }
  @media (max-width: 720px) { .grid { grid-template-columns: 1fr; } }
  .card { background: #161b22; border: 1px solid #21262d; border-radius: 12px; padding: 20px; }
  .card h2 { font-size: 12px; text-transform: uppercase; letter-spacing: .6px;
             color: #8b949e; margin: 0 0 12px; font-weight: 600; }
  .reading { font-size: 60px; font-weight: 700; line-height: 1; }
  .reading .unit { font-size: 24px; color: #8b949e; font-weight: 500; }
  .reading.temp { color: #58a6ff; }
  .reading.hum  { color: #2dd4bf; }
  .badge { display: inline-flex; align-items: center; gap: 7px; font-size: 13px;
           font-weight: 600; padding: 5px 11px; border-radius: 999px; margin-top: 14px; }
  .dot { width: 9px; height: 9px; border-radius: 50%; }
  .online  { background: rgba(63,185,80,.15);  color: #3fb950; }
  .online  .dot { background: #3fb950; box-shadow: 0 0 0 3px rgba(63,185,80,.25); }
  .offline { background: rgba(248,81,73,.15);  color: #f85149; }
  .offline .dot { background: #f85149; }
  .sub { font-size: 12px; color: #8b949e; margin-top: 10px; }
  svg { width: 100%; height: 180px; display: block; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; margin-top: 4px; }
  th, td { text-align: left; padding: 7px 8px; border-bottom: 1px solid #21262d; }
  th { color: #8b949e; font-weight: 600; font-size: 11px; text-transform: uppercase; }
  td.v { font-variant-numeric: tabular-nums; color: #58a6ff; }
  .foot { font-size: 11px; color: #6e7681; margin-top: 18px; text-align: center; }
</style>
</head>
<body>
<header>
  <h1>🌡️ IoT Server · Temperature &amp; Humidity Telemetry</h1>
  <div class="meta" id="clock">—</div>
</header>
<div class="wrap">
  <!-- Temperature row -->
  <div class="grid">
    <div class="card">
      <h2>Temperature</h2>
      <div class="reading temp"><span id="temp">—</span><span class="unit">°C</span></div>
      <div id="badge" class="badge offline"><span class="dot"></span><span id="badgetext">waiting…</span></div>
      <div class="sub" id="templastseen">No data yet</div>
    </div>
    <div class="card">
      <h2>Temperature history</h2>
      <svg id="chart" viewBox="0 0 600 180" preserveAspectRatio="none"></svg>
      <div class="sub" id="range">—</div>
    </div>
  </div>

  <!-- Humidity row -->
  <div class="grid">
    <div class="card">
      <h2>Humidity</h2>
      <div class="reading hum"><span id="hum">—</span><span class="unit">%</span></div>
      <div class="sub" id="humlastseen">No data yet</div>
    </div>
    <div class="card">
      <h2>Humidity history</h2>
      <svg id="chartHum" viewBox="0 0 600 180" preserveAspectRatio="none"></svg>
      <div class="sub" id="rangeHum">—</div>
    </div>
  </div>

  <div class="card" style="margin-top:18px">
    <h2>Topics seen on this broker</h2>
    <table>
      <thead><tr><th>Topic</th><th>Last value</th><th>At</th><th>Age (s)</th></tr></thead>
      <tbody id="topics"><tr><td colspan="4" style="color:#6e7681">No messages yet…</td></tr></tbody>
    </table>
  </div>

  <div class="foot">Legitimate telemetry · broker on this server · separate from the attack honeypot</div>
</div>

<script>
// Draw one line+area chart into the given <svg>.
function drawChart(svgId, hist, stroke, fillRGBA, unit, rangeId) {
  const svg = document.getElementById(svgId);
  svg.innerHTML = '';
  const rangeEl = document.getElementById(rangeId);
  if (!hist.length) { if (rangeEl) rangeEl.textContent = '—'; return; }
  const W = 600, H = 180, pad = 10;
  const vals = hist.map(p => p.v);
  let min = Math.min(...vals), max = Math.max(...vals);
  if (max - min < 1) { const m=(max+min)/2; min=m-1; max=m+1; }
  const n = hist.length;
  const x = i => pad + (W - 2*pad) * (n === 1 ? 0.5 : i/(n-1));
  const y = v => pad + (H - 2*pad) * (1 - (v - min)/(max - min));
  let d = '', area = '';
  hist.forEach((p,i) => { const px=x(i), py=y(p.v);
    d += (i?'L':'M')+px.toFixed(1)+' '+py.toFixed(1)+' ';
    area += (i?'L':'M')+px.toFixed(1)+' '+py.toFixed(1)+' '; });
  area += 'L'+x(n-1).toFixed(1)+' '+(H-pad)+' L'+x(0).toFixed(1)+' '+(H-pad)+' Z';
  const ns='http://www.w3.org/2000/svg';
  const fill=document.createElementNS(ns,'path');
  fill.setAttribute('d',area); fill.setAttribute('fill',fillRGBA);
  svg.appendChild(fill);
  const line=document.createElementNS(ns,'path');
  line.setAttribute('d',d); line.setAttribute('fill','none');
  line.setAttribute('stroke',stroke); line.setAttribute('stroke-width','2');
  line.setAttribute('vector-effect','non-scaling-stroke'); svg.appendChild(line);
  const last=hist[n-1];
  const dot=document.createElementNS(ns,'circle');
  dot.setAttribute('cx',x(n-1)); dot.setAttribute('cy',y(last.v));
  dot.setAttribute('r','3.5'); dot.setAttribute('fill',stroke); svg.appendChild(dot);
  if (rangeEl) rangeEl.textContent =
    'min ' + min.toFixed(1) + unit + ' · max ' + max.toFixed(1) + unit + ' · ' + n + ' points';
}

async function tick() {
  try {
    const r = await fetch('/api/data'); const d = await r.json();
    document.getElementById('clock').textContent = d.now;

    if (d.temp) {
      document.getElementById('temp').textContent = Number(d.temp.value).toFixed(1);
      document.getElementById('templastseen').textContent =
        'Last reading at ' + d.temp.time + ' (' + d.temp.age + 's ago)';
    }
    if (d.hum) {
      document.getElementById('hum').textContent = Number(d.hum.value).toFixed(1);
      document.getElementById('humlastseen').textContent =
        'Last reading at ' + d.hum.time + ' (' + d.hum.age + 's ago)';
    }

    const badge = document.getElementById('badge');
    const btext = document.getElementById('badgetext');
    if (d.online) { badge.className = 'badge online'; btext.textContent = 'Device online'; }
    else { badge.className = 'badge offline'; btext.textContent = 'Device offline / no data'; }

    drawChart('chart',    d.history,     '#58a6ff', 'rgba(88,166,255,.12)', '°C', 'range');
    drawChart('chartHum', d.history_hum, '#2dd4bf', 'rgba(45,212,191,.12)', '%',  'rangeHum');

    const tb = document.getElementById('topics');
    const keys = Object.keys(d.topics);
    if (keys.length) {
      tb.innerHTML = keys.sort().map(k => {
        const t = d.topics[k];
        return '<tr><td>'+k+'</td><td class="v">'+t.value+'</td><td>'+t.time+'</td><td>'+t.age+'</td></tr>';
      }).join('');
    }
  } catch (e) { /* server not ready; retry next tick */ }
}
tick(); setInterval(tick, 2000);
</script>
</body>
</html>"""


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.startswith("/api/data"):
            body = json.dumps(snapshot()).encode("utf-8")
            self._send(200, body, "application/json")
        elif self.path in ("/", "/index.html"):
            self._send(200, PAGE.encode("utf-8"), "text/html; charset=utf-8")
        else:
            self._send(404, b"not found", "text/plain")

    def log_message(self, *args):  # keep the console quiet
        pass


def main():
    threading.Thread(target=mqtt_loop, daemon=True).start()
    server = ThreadingHTTPServer(("0.0.0.0", HTTP_PORT), Handler)
    print(f"Temperature & humidity dashboard on http://0.0.0.0:{HTTP_PORT}/  "
          f"(subscribing to {SUB_TOPIC} on {BROKER_HOST})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopping")


if __name__ == "__main__":
    main()