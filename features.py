"""
Feature definitions shared by training AND the live detector on the gateway.

Rule: anything that turns a raw value into a model feature lives here, so the model
sees exactly the same transformation at training time (notebooks) and on the gateway
(live Suricata flows). If a transformation exists only in a notebook, the live
detector will compute something different and the model silently gets worse.

Flow of data:
    TON_IoT row  --(notebook 01)-------------------------------+
                                                               |--> BASE_COLUMNS --> one_hot_fixed() --> model
    Suricata flow event --> flow_event_to_record()             |
                        --> suricata_records_to_features() ----+
"""
import numpy as np
import pandas as pd

from config import ETH_HEADER_BYTES, USE_DST_PORT

# ----------------------------------------------------------------------------
# Column sets
# ----------------------------------------------------------------------------
IDENTIFIER_COLUMNS = ["src_ip", "src_port", "dst_ip", "dst_port"]   # kept for tracing, NOT model inputs
NUMERIC_FEATURES = ["duration", "src_bytes", "dst_bytes", "src_pkts", "dst_pkts"]
CATEGORICAL_FEATURES = ["proto", "service"]
BASE_COLUMNS = IDENTIFIER_COLUMNS + CATEGORICAL_FEATURES + NUMERIC_FEATURES

# Columns of the cleaned per-source tables in data/interim/
#   attack_type : class label (TON_IoT names)
#   source      : "ton_iot" or "lab"
#   session     : lab campaign run ("S1", "S2"...); "ton_iot" for TON rows
#   window_id   : which attack window / episode a lab flow came from; -1 for TON rows
INTERIM_COLUMNS = BASE_COLUMNS + ["attack_type", "source", "session", "window_id"]

# ----------------------------------------------------------------------------
# Shared categorical vocabulary
# ----------------------------------------------------------------------------
# Only categories that exist in BOTH datasets get their own column. ssh/mqtt/telnet
# never appear in TON_IoT's "service", so a dedicated column would let the model
# separate "lab" from "TON_IoT" instead of "attack" from "normal".
PROTO_CATEGORIES = ["tcp", "udp", "icmp", "other"]
SERVICE_CATEGORIES = ["unknown", "http", "tls", "dns", "ftp", "smb", "other"]

# Zeek (TON_IoT) service names -> shared vocabulary. Anything not listed -> "other".
TON_SERVICE_MAP = {
    "-": "unknown",
    "unknown": "unknown",
    "http": "http",
    "ssl": "tls",
    "dns": "dns",
    "ftp": "ftp",
    "smb": "smb",
    "smb;gssapi": "smb",
}
# Suricata app_proto -> shared vocabulary.
# Missing app_proto (no payload seen, e.g. a lone SYN) behaves like Zeek's "-", so it becomes "unknown" too.
SURICATA_SERVICE_MAP = {
    "unknown": "unknown",
    "failed": "unknown",
    "http": "http",
    "tls": "tls",
    "dns": "dns",
    "ftp": "ftp",
    "ftp-data": "ftp",
    "smb": "smb",
    "ssh": "unknown",
    "mqtt": "unknown",
}


def normalize_proto(s: pd.Series) -> pd.Series:
    """'TCP'/'tcp' -> 'tcp', 'ICMP'/'IPv6-ICMP' -> 'icmp', anything else -> 'other'."""
    s = s.astype(str).str.strip().str.lower()
    out = pd.Series("other", index=s.index, dtype=object)
    out[s == "tcp"] = "tcp"
    out[s == "udp"] = "udp"
    out[s.str.contains("icmp")] = "icmp"
    return out


def map_service(s: pd.Series, mapping: dict) -> pd.Series:
    """Translate a service / app_proto column to the shared vocabulary."""
    s = s.fillna("unknown").astype(str).str.strip().str.lower()
    return s.map(mapping).fillna("other").astype(object)


# ----------------------------------------------------------------------------
# Suricata -> features (used by notebook 02 AND by the gateway detector)
# ----------------------------------------------------------------------------
def flow_event_to_record(ev: dict):
    """Turn one eve.json event into a flat dict of raw flow fields.

    Returns None for anything that is not a "flow" event. No feature logic here:
    the values are kept exactly as Suricata wrote them.
    """
    if ev.get("event_type") != "flow":
        return None
    fl = ev.get("flow", {})
    return {
        "flow_id": ev.get("flow_id"),
        "src_ip": ev.get("src_ip"),
        "src_port": ev.get("src_port", 0),
        "dst_ip": ev.get("dest_ip"),
        "dst_port": ev.get("dest_port", 0),
        "proto": ev.get("proto"),
        "app_proto": ev.get("app_proto"),
        "flow_start": fl.get("start"),
        "flow_end": fl.get("end"),
        "bytes_toserver": fl.get("bytes_toserver", 0),
        "bytes_toclient": fl.get("bytes_toclient", 0),
        "pkts_toserver": fl.get("pkts_toserver", 0),
        "pkts_toclient": fl.get("pkts_toclient", 0),
        "state": fl.get("state"),
        "reason": fl.get("reason"),
    }


def suricata_records_to_features(rec: pd.DataFrame) -> pd.DataFrame:
    """Raw Suricata flow records -> the BASE_COLUMNS used everywhere else.

    - duration  = end - start (seconds)
    - src/dst_bytes = Suricata bytes minus the Ethernet header of every packet,
                      so they match TON_IoT's *_ip_bytes (IP header included)
    - proto / service translated to the shared vocabulary
    The flow start time is kept as "flow_start" for labeling (not a model feature).
    """
    out = pd.DataFrame(index=rec.index)
    for c in IDENTIFIER_COLUMNS:
        out[c] = rec[c]
    out["src_port"] = pd.to_numeric(out["src_port"], errors="coerce").fillna(0).astype(int)
    out["dst_port"] = pd.to_numeric(out["dst_port"], errors="coerce").fillna(0).astype(int)

    start = pd.to_datetime(rec["flow_start"], format="ISO8601", utc=True)
    end = pd.to_datetime(rec["flow_end"], format="ISO8601", utc=True)
    out["flow_start"] = start
    out["duration"] = (end - start).dt.total_seconds().clip(lower=0)

    pkts_s = pd.to_numeric(rec["pkts_toserver"], errors="coerce").fillna(0)
    pkts_c = pd.to_numeric(rec["pkts_toclient"], errors="coerce").fillna(0)
    bytes_s = pd.to_numeric(rec["bytes_toserver"], errors="coerce").fillna(0)
    bytes_c = pd.to_numeric(rec["bytes_toclient"], errors="coerce").fillna(0)
    out["src_pkts"] = pkts_s.astype(int)
    out["dst_pkts"] = pkts_c.astype(int)
    out["src_bytes"] = (bytes_s - ETH_HEADER_BYTES * pkts_s).clip(lower=0).astype(int)
    out["dst_bytes"] = (bytes_c - ETH_HEADER_BYTES * pkts_c).clip(lower=0).astype(int)

    out["proto"] = normalize_proto(rec["proto"])
    out["service"] = map_service(rec["app_proto"], SURICATA_SERVICE_MAP)
    return out


# ----------------------------------------------------------------------------
# Model matrix
# ----------------------------------------------------------------------------
def model_feature_columns() -> list:
    """Ordered list of the columns the model is trained on (after one-hot encoding)."""
    cols = list(NUMERIC_FEATURES)
    if USE_DST_PORT:
        cols = ["dst_port"] + cols
    cols += [f"proto_{c}" for c in PROTO_CATEGORIES]
    cols += [f"service_{c}" for c in SERVICE_CATEGORIES]
    return cols


def one_hot_fixed(df: pd.DataFrame) -> pd.DataFrame:
    """One-hot encoding with FIXED category lists.

    pd.get_dummies() would create columns only for the values present in the data,
    so a live batch without e.g. ICMP would have fewer columns than the training set.
    Fixed lists guarantee identical columns for train, test and live traffic.
    """
    out = df.copy()
    for c in PROTO_CATEGORIES:
        out[f"proto_{c}"] = (out["proto"] == c).astype(int)
    for c in SERVICE_CATEGORIES:
        out[f"service_{c}"] = (out["service"] == c).astype(int)
    return out


def build_model_matrix(df: pd.DataFrame) -> pd.DataFrame:
    """BASE_COLUMNS table -> model input with the exact column order of training."""
    X = one_hot_fixed(df)[model_feature_columns()]
    return X.astype(np.float64)
