#!/usr/bin/env python3
"""
Real-time intrusion detector for the gateway.

It reads Suricata flow events from eve.json, rebuilds the SAME features used in
training (features.suricata_records_to_features), runs the saved model
(models/ids_model.joblib) and raises an alert when a flow is predicted as an
attack. Per source IP, it escalates to a HIGH alert when several attack flows
appear within a short window - that escalation is what the firewall-isolation
step will act on, so one stray flagged flow never isolates a device.

Two modes:
  batch  (default)  score an existing eve.json once, print a summary, measure latency
  --follow          tail eve.json live and score each new flow as Suricata writes it

Optional explainability:
  --explain         attach the top SHAP features ('why') to each alert and to
                    alerts.csv, using gateway/explain.py (XGBoost native TreeSHAP,
                    no extra packages). Computed only for flagged flows.

Examples (run on the gateway, inside the project root):
  python gateway/detector.py --eve data/raw/eve.json
  sudo <venv>/bin/python gateway/detector.py --eve /var/log/suricata/eve.json --follow --isolate --explain
  python gateway/detector.py --eve data/raw/eve.json --only-honeypot --min-flows 5 --window 30

Needs (gateway venv):  pip install pandas scikit-learn xgboost joblib
eve.json is root-owned, so --follow on the live file needs sudo (or add your user to
the 'adm' group). The model was trained with XGBoost, so xgboost must be installed.
"""
import argparse
import json
import os
import sys
import time
from collections import defaultdict, deque
from pathlib import Path

# project root + this folder on the path, so config.py / features.py / isolate.py import
HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))

import numpy as np
import pandas as pd
import joblib

from config import EVE_JSON, HONEYPOT_IPS, KALI_IPS, MODELS_DIR
from features import flow_event_to_record, one_hot_fixed, suricata_records_to_features
import isolate

ATTACK = "attack"   # anything the model predicts that is not "normal"


# ----------------------------------------------------------------------------
# model
# ----------------------------------------------------------------------------
def load_bundle(path):
    """Load the saved model bundle; return predictor, feature-matrix builder, metadata, bundle."""
    b = joblib.load(path)
    model, feats, le = b["model"], b["features"], b.get("label_encoder")

    def build_X(records: pd.DataFrame) -> pd.DataFrame:
        """Raw Suricata flow records -> the exact model-input matrix (one row per flow)."""
        base = suricata_records_to_features(records)
        return one_hot_fixed(base).reindex(columns=feats, fill_value=0).astype(float)

    def predict(records: pd.DataFrame) -> np.ndarray:
        """Raw Suricata flow records -> array of predicted class names."""
        pred = model.predict(build_X(records))
        if le is not None:                       # XGBoost predicts encoded ints
            pred = le.inverse_transform(pred)
        return np.asarray(pred, dtype=object)

    return predict, build_X, b.get("model_name", type(model).__name__), feats, b


# ----------------------------------------------------------------------------
# helpers
# ----------------------------------------------------------------------------
def in_scope(rec, only_honeypot):
    if not only_honeypot:
        return True
    return rec["src_ip"] in HONEYPOT_IPS or rec["dst_ip"] in HONEYPOT_IPS \
        or rec["src_ip"] in KALI_IPS or rec["dst_ip"] in KALI_IPS


class IPEscalator:
    """Raise a HIGH alert when an IP produces >= min_flows attack flows within `window` s."""
    def __init__(self, min_flows, window, cooldown=60):
        self.min_flows, self.window, self.cooldown = min_flows, window, cooldown
        self.hits = defaultdict(deque)
        self.last_alert = {}

    def add(self, ip, now):
        dq = self.hits[ip]
        dq.append(now)
        while dq and dq[0] < now - self.window:
            dq.popleft()
        if len(dq) >= self.min_flows and now - self.last_alert.get(ip, -1e9) >= self.cooldown:
            self.last_alert[ip] = now
            return len(dq)          # number of attack flows in the window
        return 0


def explain_why(explainer, X_row, pred, k):
    """Safe wrapper: returns the 'why' string or '' if explanations are off/failing."""
    if explainer is None:
        return ""
    try:
        return explainer.format_short(explainer.top_features(X_row, pred, k))
    except Exception:
        return ""


def write_alert(fh, detected_at, brow, pred, why=""):
    """Append one flagged flow to the alerts CSV (brow = a suricata_records_to_features row)."""
    why = str(why).replace(",", " ").replace("\n", " ")   # keep one field per column in the CSV
    fh.write(",".join(str(x) for x in [
        f"{detected_at:.3f}", brow["src_ip"], brow["dst_ip"], brow["dst_port"],
        brow["proto"], brow["service"], pred,
        brow["src_pkts"], brow["dst_pkts"],
        brow["src_bytes"], brow["dst_bytes"], round(brow["duration"], 3), why,
    ]) + "\n")
    fh.flush()


ALERT_HEADER = ("detected_at,src_ip,dst_ip,dst_port,proto,service,predicted,"
                "src_pkts,dst_pkts,src_bytes,dst_bytes,duration,why\n")


def open_alert_log(path):
    new = not Path(path).exists()
    fh = open(path, "a", encoding="utf-8")
    if new:
        fh.write(ALERT_HEADER)
    return fh


# ----------------------------------------------------------------------------
# batch
# ----------------------------------------------------------------------------
def run_batch(args, predict, build_X, explainer):
    records = []
    with open(args.eve, encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            rec = flow_event_to_record(ev)
            if rec and in_scope(rec, args.only_honeypot):
                records.append(rec)

    if not records:
        print("no flow events in scope")
        return
    df = pd.DataFrame(records)
    base = suricata_records_to_features(df)

    t0 = time.perf_counter()
    preds = predict(df)
    dt = time.perf_counter() - t0
    print(f"scored {len(df):,} flows in {dt:.2f}s ({dt / len(df) * 1000:.3f} ms/flow, batched)\n")

    print("predicted class distribution:")
    print(pd.Series(preds).value_counts().to_string(), "\n")

    attacks = preds != "normal"
    print(f"flows predicted as attacks: {attacks.sum():,} / {len(df):,} ({attacks.mean():.1%})")
    if attacks.any():
        top = (pd.DataFrame({"src_ip": df["src_ip"][attacks], "pred": preds[attacks]})
               .groupby("src_ip").size().sort_values(ascending=False).head(10))
        print("\ntop source IPs by attack flows:")
        print(top.to_string())

    # per-flow latency, the number for the report (run this on the gateway VM)
    one = df.iloc[[0]]
    predict(one)                                   # warm-up
    samples = []
    for i in range(min(300, len(df))):
        s = time.perf_counter(); predict(df.iloc[[i]]); samples.append((time.perf_counter() - s) * 1000)
    p50, p95, p99 = np.percentile(samples, [50, 95, 99])
    print(f"\nsingle-flow latency: p50 {p50:.2f} ms | p95 {p95:.2f} ms | p99 {p99:.2f} ms")

    if args.alert_log:
        esc = IPEscalator(args.min_flows, args.window)
        X_all = build_X(df) if explainer is not None else None
        flagged = base[attacks].copy()
        flagged["__pred"] = preds[attacks]
        flagged = flagged.sort_values("flow_start")        # replay in time order
        high = defaultdict(int)
        with open_alert_log(args.alert_log) as fh:
            for idx, brow in flagged.iterrows():
                ts = brow["flow_start"].timestamp() if pd.notna(brow["flow_start"]) else time.time()
                why = explain_why(explainer, X_all.loc[[idx]], brow["__pred"], args.explain_k) \
                    if explainer is not None else ""
                write_alert(fh, ts, brow, brow["__pred"], why)
                if esc.add(brow["src_ip"], ts):
                    high[brow["src_ip"]] += 1
        print(f"\nflagged flows written to {args.alert_log}")
        if explainer is not None:
            print("each alert row includes a 'why' (top SHAP features)")
        if high:
            print(f"IPs that would be isolated (>= {args.min_flows} attack flows in {args.window}s):")
            for ip, n in sorted(high.items(), key=lambda kv: -kv[1]):
                print(f"  {ip}: {n} escalation window(s)")


# ----------------------------------------------------------------------------
# follow
# ----------------------------------------------------------------------------
def run_follow(args, predict, build_X, model_name, explainer):
    esc = IPEscalator(args.min_flows, args.window)
    fh = open_alert_log(args.alert_log) if args.alert_log else None
    if args.protect:
        isolate.PROTECTED_IPS |= {ip.strip() for ip in args.protect.split(",") if ip.strip()}
    print(f"[detector] model={model_name} watching {args.eve} (Ctrl+C to stop)")
    print(f"[detector] HIGH alert when an IP reaches {args.min_flows} attack flows in {args.window}s")
    if args.isolate:
        print(f"[detector] ISOLATION ON: block for {args.block_seconds}s"
              + (" (dry-run)" if args.dry_run_iptables else "")
              + f" | protected: {sorted(isolate.PROTECTED_IPS)}")
    print()
    last_expire = 0.0

    f = open(args.eve, encoding="utf-8", errors="replace")
    if not args.from_start:
        f.seek(0, os.SEEK_END)                     # only new flows
    inode = os.fstat(f.fileno()).st_ino

    try:
        while True:
            line = f.readline()
            if not line:
                # expire old firewall blocks (at most once a second), handle rotation, then wait
                if args.isolate and time.time() - last_expire > 1:
                    isolate.expire_due(args.dry_run_iptables)
                    last_expire = time.time()
                try:
                    if os.stat(args.eve).st_ino != inode or os.stat(args.eve).st_size < f.tell():
                        f.close(); f = open(args.eve, encoding="utf-8", errors="replace")
                        inode = os.fstat(f.fileno()).st_ino
                        continue
                except FileNotFoundError:
                    pass
                time.sleep(0.3)
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            rec = flow_event_to_record(ev)
            if not rec or not in_scope(rec, args.only_honeypot):
                continue

            df1 = pd.DataFrame([rec])
            t0 = time.perf_counter()
            pred = predict(df1)[0]
            ms = (time.perf_counter() - t0) * 1000
            if pred == "normal":
                continue

            now = time.time()
            brow = suricata_records_to_features(df1).iloc[0]
            why = explain_why(explainer, build_X(df1), pred, args.explain_k) \
                if explainer is not None else ""
            line_out = (f"[ALERT] {pred:9s} {rec['src_ip']}->{rec['dst_ip']}:{rec['dst_port']} "
                        f"proto={brow['proto']} pkts={brow['src_pkts']}/{brow['dst_pkts']} "
                        f"bytes={brow['src_bytes']}/{brow['dst_bytes']} ({ms:.1f} ms)")
            if why:
                line_out += f"\n          why: {why}"
            print(line_out)
            if fh:
                write_alert(fh, now, brow, pred, why)
            n = esc.add(rec["src_ip"], now)
            if n:
                print(f"  >>> [HIGH] {rec['src_ip']}: {n} attack flows in {args.window}s "
                      f"- candidate for isolation")
                if args.isolate:
                    isolate.block(rec["src_ip"], args.block_seconds, args.dry_run_iptables)
    except KeyboardInterrupt:
        print("\n[detector] stopped")
    finally:
        f.close()
        if fh:
            fh.close()


# ----------------------------------------------------------------------------
# main
# ----------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description="Gateway ML intrusion detector")
    ap.add_argument("--eve", default=str(EVE_JSON), help="path to eve.json")
    ap.add_argument("--model", default=str(MODELS_DIR / "ids_model.joblib"))
    ap.add_argument("--follow", action="store_true", help="tail the file live")
    ap.add_argument("--from-start", action="store_true", help="in follow mode, also process existing lines")
    ap.add_argument("--only-honeypot", action="store_true", help="score only flows touching the lab hosts")
    ap.add_argument("--alert-log", default=str(ROOT / "gateway" / "alerts.csv"))
    ap.add_argument("--min-flows", type=int, default=5, help="attack flows per IP to raise a HIGH alert")
    ap.add_argument("--window", type=int, default=30, help="escalation window in seconds")
    ap.add_argument("--isolate", action="store_true", help="block a HIGH IP with iptables (follow mode)")
    ap.add_argument("--block-seconds", type=int, default=120, help="how long an isolation lasts")
    ap.add_argument("--protect", default="", help="comma-separated IPs never to block (added to defaults)")
    ap.add_argument("--dry-run-iptables", action="store_true", help="print iptables commands, don't run them")
    ap.add_argument("--explain", action="store_true",
                    help="attach top-SHAP features ('why') to each alert (needs gateway/explain.py)")
    ap.add_argument("--explain-k", type=int, default=3, help="number of features in each 'why'")
    args = ap.parse_args()

    predict, build_X, model_name, feats, bundle = load_bundle(args.model)
    print(f"[detector] loaded {model_name} with {len(feats)} features from {args.model}")

    explainer = None
    if args.explain:
        try:
            from explain import AlertExplainer
            explainer = AlertExplainer(bundle)
            backend = "xgboost native" if explainer._booster is not None else "shap lib"
            print(f"[detector] SHAP explanations: ON ({backend}, top-{args.explain_k} features per alert)")
        except Exception as e:
            print(f"[detector] SHAP explanations OFF ({e})")

    if args.follow:
        run_follow(args, predict, build_X, model_name, explainer)
    else:
        run_batch(args, predict, build_X, explainer)


if __name__ == "__main__":
    main()
