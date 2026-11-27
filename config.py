"""
Central configuration for the IoT-IDS data pipeline.

Every notebook imports its settings from here, so a value is changed in ONE place
and all notebooks (and later the gateway detector) stay consistent.

Folder layout expected (relative to the project root):
    data/raw/        files copied from the VMs + the TON_IoT CSV (never modified)
    data/interim/    cleaned tables, one per source (notebooks 01 and 02)
    data/processed/  final train/test split + schema.json (notebook 03)
    models/          trained model + metrics (notebook 04)
"""
from pathlib import Path

# ----------------------------------------------------------------------------
# Paths
# ----------------------------------------------------------------------------
DATA_DIR = Path("data")
RAW_DIR = DATA_DIR / "raw"
INTERIM_DIR = DATA_DIR / "interim"
PROCESSED_DIR = DATA_DIR / "processed"
MODELS_DIR = Path("models")

TON_IOT_CSV = RAW_DIR / "Train_Test_Network.csv"
EVE_JSON = RAW_DIR / "eve.json"              # Suricata log copied from the gateway
ATTACK_LOG_CSV = RAW_DIR / "attack_log.csv"  # attack timeline written on Kali

# Optional evidence files from the honeypot VM. They are only used to check / rebuild the attack timeline.
# If a file is missing, the notebook skips it.
CAMERA_LOG = RAW_DIR / "camera.log"    # ~/camera/log/camera.log  (nginx, has POST bodies)
COWRIE_JSON = RAW_DIR / "cowrie.json"  # /var/lib/docker/volumes/cowrie-logs/_data/cowrie.json

# ----------------------------------------------------------------------------
# Lab network
# ----------------------------------------------------------------------------
# Kali had 192.168.50.10 before the network split, 192.168.60.10 after it.
KALI_IPS = ["192.168.60.10", "192.168.50.10"]
HONEYPOT_IPS = ["192.168.50.20" , "192.168.0.135"]

# Suricata names the flow initiator "src".
# Most attack flows go Kali -> honeypot, but some flows are recorded the other way round
# (e.g. SYN-ACKs seen after the original flow timed out during a flood).
# True = flows in BOTH directions between Kali and the honeypot inside an attack window get the attack label.
LABEL_BOTH_DIRECTIONS = True

# ----------------------------------------------------------------------------
# Attack timeline (attack_log.csv)
# ----------------------------------------------------------------------------
# Column names in attack_log.csv. "session" is optional (added by run_campaign.sh).
ATTACK_LOG_COLUMNS = {
    "start": "start_time",
    "end": "end_time",
    "attack": "attack_type",
    "tool": "tool",
    "target": "target",
    "notes": "description",
    "session": "session",
}
# Time zone of timestamps WITHOUT an explicit zone. Timestamps ending in "Z" are UTC anyway.
ATTACK_LOG_TZ = "UTC"
# Shift added to every attack_log timestamp, in seconds.
# Use it if notebook 02 shows a constant clock difference between Kali and the gateway (e.g. 3600 for a 1 h error).
ATTACK_LOG_OFFSET_SECONDS = 0

# Attack names used in the logs -> TON_IoT class names.
ATTACK_NAME_TO_CLASS = {
    "scanning": "scanning",
    "password": "password",
    "injection": "injection",
    "xss": "xss",
    "dos": "dos",
    "normal": "normal",
    "normal_baseline": "normal",
}

# A flow belongs to a window if its START time is inside [start - pad, end + pad].
# Absorbs small clock differences between Kali and the gateway.
TIME_PAD_SECONDS = 5

# Where notebook 02 takes the attack windows from:
#   "attack_log"    -> attack_log.csv (reliable only if times were written automatically)
#   "reconstructed" -> windows rebuilt from the traffic itself (notebook 02, section 7),
#                      after you review data/interim/reconstructed_windows.csv
WINDOW_SOURCE = "attack_log"
RECONSTRUCTED_AUTO_CSV = INTERIM_DIR / "reconstructed_windows_auto.csv"  # rewritten on every run
RECONSTRUCTED_REVIEWED_CSV = INTERIM_DIR / "reconstructed_windows.csv"   # reviewed copy

# Parameters of the window reconstruction (notebook 02, section 7)
SCAN_BIN_SECONDS = 10       # time bins used to spot port scans
SCAN_MIN_PORTS = 100        # >= this many distinct destination ports in one bin = scan
EPISODE_GAP_SECONDS = 120   # a pause longer than this starts a new episode
MIN_EPISODE_FLOWS = 20      # smaller episodes are flagged "review" (likely manual tests)

# ----------------------------------------------------------------------------
# TON_IoT
# ----------------------------------------------------------------------------
# Zeek's src_bytes/dst_bytes count PAYLOAD bytes only,
# while Suricata's bytes_toserver/bytes_toclient count whole packets.
# The TON_IoT columns that measure whole IP packets are src_ip_bytes/dst_ip_bytes, so we read those.
# key = name in our tables, value = TON_IoT column it comes from.
TON_BYTES_SOURCE = {
    "src_bytes": "src_ip_bytes",
    "dst_bytes": "dst_ip_bytes"
}

EXPECTED_CLASSES = [
    "normal", "backdoor", "ddos", "dos", "injection",
    "password", "ransomware", "scanning", "xss", "mitm",
]

# Suricata counts the 14-byte Ethernet header in its byte counters, Zeek's *_ip_bytes do not.
# This is subtracted per packet. Notebook 02 section 9 checks it on the data:
# set to 0 if the check shows Suricata bytes already start at the IP header.
ETH_HEADER_BYTES = 14

# ----------------------------------------------------------------------------
# Model features
# ----------------------------------------------------------------------------
# Ports are excluded: lab ports (2222, 2223, 1883...) never appear in TON_IoT,
# so the model would learn "port 2222 = password" instead of the traffic behaviour.
USE_DST_PORT = False

# ----------------------------------------------------------------------------
# Merge and split (notebook 03)
# ----------------------------------------------------------------------------
TEST_SIZE = 0.2
RANDOM_STATE = 42
DROP_DUPLICATES = True       # exact duplicate rows are removed inside each source
# The uncapped hping3 flood produced tens of thousands of almost identical flows.
# Cap the lab rows per (session, class) so one flood cannot dominate training.
LAB_MAX_PER_CLASS = 5000
# Lab sessions kept entirely for testing (e.g. ["S3"]).
# Empty list = random split of lab rows,
# which is optimistic because flows from the same attack run end up in both train and test.
# Use a held-out session as soon as you have 2+ campaign runs.
LAB_TEST_SESSIONS = ["S2"]

# ----------------------------------------------------------------------------
# Model selection (notebook 04)
# ----------------------------------------------------------------------------
LATENCY_BUDGET_MS = 20       # p95 single-flow prediction time allowed on the gateway
CHOSEN_MODEL = "XGBoost"     # None = automatic choice, or e.g. "RF", "XGBoost", "DecisionTree"
