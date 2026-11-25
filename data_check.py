"""
Quick sanity check of the raw files, before running the notebooks.

Run from the project root:   python data_check.py

It answers three questions in a few seconds:
  1. Is the TON_IoT CSV the expected file (shape, columns, classes)?
  2. Which time range does eve.json cover?
  3. Do the windows of attack_log.csv fall inside that time range?
     (If not, labeling in notebook 02 finds 0 flows.)
"""
import json

import pandas as pd

from config import (ATTACK_LOG_COLUMNS, ATTACK_LOG_CSV, ATTACK_LOG_OFFSET_SECONDS, ATTACK_LOG_TZ,
                    EVE_JSON, EXPECTED_CLASSES, TON_IOT_CSV)

pd.set_option("display.width", 160)

# ----------------------------------------------------------------------------
# 1. TON_IoT
# ----------------------------------------------------------------------------
print("=" * 70, "\n1. TON_IoT:", TON_IOT_CSV)
if TON_IOT_CSV.exists():
    ton = pd.read_csv(TON_IOT_CSV, low_memory=False)
    print("shape:", ton.shape)
    print("classes:\n", ton["type"].value_counts().to_string())
    missing = set(EXPECTED_CLASSES) - set(ton["type"].unique())
    print("expected classes missing:", missing or "none")
else:
    print("file not found")

# ----------------------------------------------------------------------------
# 2. eve.json
# ----------------------------------------------------------------------------
print("=" * 70, "\n2. eve.json:", EVE_JSON)
first = last = None
n_flow = n_bad = 0
if EVE_JSON.exists():
    with open(EVE_JSON, encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                n_bad += 1
                continue
            if ev.get("event_type") != "flow":
                continue
            n_flow += 1
            t = ev["flow"]["start"]
            first = t if first is None or t < first else first   # same format -> string order works
            last = t if last is None or t > last else last
    first_utc = pd.to_datetime(first, format="ISO8601", utc=True)
    last_utc = pd.to_datetime(last, format="ISO8601", utc=True)
    print(f"flow events: {n_flow:,} | unparsable lines: {n_bad}")
    print(f"first flow start: {first_utc}   last flow start: {last_utc}   (UTC)")
else:
    print("file not found")

# ----------------------------------------------------------------------------
# 3. attack_log.csv
# ----------------------------------------------------------------------------
print("=" * 70, "\n3. attack_log.csv:", ATTACK_LOG_CSV)
if ATTACK_LOG_CSV.exists() and first is not None:
    log = pd.read_csv(ATTACK_LOG_CSV)
    c = ATTACK_LOG_COLUMNS
    offset = pd.Timedelta(seconds=ATTACK_LOG_OFFSET_SECONDS)
    for key in ("start", "end"):
        t = pd.to_datetime(log[c[key]], format="ISO8601")
        t = t.dt.tz_localize(ATTACK_LOG_TZ) if t.dt.tz is None else t
        log[key] = t.dt.tz_convert("UTC") + offset
    # a window is usable if it overlaps the capture, even partly
    log["inside_eve_range"] = (log["start"] <= last_utc) & (log["end"] >= first_utc)
    print(log[[c["attack"], "start", "end", "inside_eve_range"]].to_string())
    n_out = int((~log["inside_eve_range"]).sum())
    if n_out:
        print(f"\n!! {n_out} window(s) are outside the eve.json time range -> they cannot match any flow.")
        print("   Either eve.json is an older copy, or the times in attack_log.csv are wrong.")
else:
    print("file not found (or eve.json missing)")
