# IoT Honeypot + ML Intrusion Detection on a Gateway

An isolated lab that imitates vulnerable IoT devices, lures and generates attacks,
and detects them in real time on the gateway with a machine-learning model trained
on the public **TON_IoT** dataset plus traffic captured in the lab. Flagged devices
are automatically isolated by the firewall, and every alert is explained with SHAP.

> University project : *Honeypot IoT et détection d'intrusion par IA sur passerelle*.
> Runs entirely in an **isolated virtual lab**; see [Ethics & safety](#ethics--safety).

---

## What it does

- **Honeypots** imitate vulnerable IoT: a fake IP camera (HTTP login), SSH/Telnet
  (Cowrie), and an exposed MQTT broker (bait for attackers).
- **Attack generation** from Kali: scanning, SSH/Telnet brute force, HTTP login
  brute force, SQL injection and XSS against the camera, plus normal baseline traffic.
- **Suricata** on the gateway records every flow to `eve.json`.
- **ML detection**: an XGBoost model classifies each flow (normal + 9 attack types)
  using only features the gateway can compute from flow records.
- **Automatic isolation**: when one source IP produces several attack flows within a
  short window, the gateway blocks it with `iptables` (auto-expiring).
- **Dashboards**: a live attack dashboard (flagged flows, isolated IPs, recent alerts)
  and a separate temperature dashboard for the legitimate device telemetry.
- **Explainability (SHAP)**: global + per-alert explanations in the notebook (report),
  and a live `why:` on every gateway alert.
- **Real device**: an ESP32 publishes temperature over Wi-Fi through the gateway to the
  real broker, and doubles as an attack target.

## Architecture

```
                  ┌──────────────────────────── gateway (IDS) ─────────────────────────────┐
   Kali           │  Suricata (eve.json)  ·  detector.py  ·  isolate.py                    │
  (attacker) ─────┤  iptables FORWARD     ·  attack dashboard :8080                        │
 iot-attack 60.x  │  forwards & routes:   60.x  ·  192.168.0.x   ↔   50.x                  │
                  └─────┬─────────────────────────────────────────────┬────────────────────┘
               iot-lab  │ 50.x                  enp0s10 192.168.0.159 │ (bridged to router)
            ┌───────────┴──────────┐                      ┌───────────┴───────────┐
            │ honeypot 50.20       │                      │ Wi-Fi router .1       │  physical AP
            │  camera / SSH /      │                      └───────────┬───────────┘
            │  bait MQTT broker    │                                  │ Wi-Fi
            └──────────────────────┘                      ┌───────────┴─────────────────┐
            ┌──────────────────────┐                      │ ESP32  192.168.0.135 +DHT11 │
            │ iot-server 50.30     │                      │  temp/hum → broker 50.30    │
            │  real MQTT broker +  │                      │  HTTP :80 = attack target   │
            │  temperature dash    │                      │  default gateway → .159     │
            │  :8081               │                      └─────────────────────────────┘
            └──────────────────────┘
```

Every device-to-service flow crosses the gateway, so Suricata and the detector see
all of it, legitimate telemetry and attacks alike.

## Repository structure

```
iot-ids/
├── README.md                 ← you are here
├── .gitignore
├── requirements.txt
├── config.py                 central configuration (IPs, paths, chosen model, thresholds)
├── features.py               shared feature engineering (train == serve)
├── data_check.py             sanity checks on the captured lab data
│
├── notebooks/
│   ├── 01_ton_iot_prep.ipynb     TON_IoT cleaning / feature reduction
│   ├── 02_lab_labeling.ipynb     label lab flows from the attack log
│   ├── 03_merge_split.ipynb      merge TON_IoT + lab, held-out session split
│   └── 04_model_training.ipynb   train / evaluate / select model + SHAP (section 12)
│
├── gateway/
│   ├── detector.py           real-time detector (batch + --follow), escalation
│   ├── isolate.py            iptables isolation (auto-expiring)
│   ├── dashboard.py          attack dashboard (stdlib web server, :8080)
│   └── explain.py            per-alert SHAP (XGBoost native TreeSHAP)
│
├── iot-server/
│   ├── temp_dashboard.py     legitimate telemetry dashboard (:8081)
│   └── sim_sensor.py         fake ESP32 publisher for testing without hardware
│
├── honeypot/
│   ├── README.md
│   ├── mqtt
│   │   └── mosquitto.conf
│   └── camera/
│       ├── default.conf      nginx config (logs login attempts to camera.log)
│       └── html
│           └── index.html   fake IP-camera login page
│
├── esp32/
│   ├── README.md                  ESP32 setup + flashing runbook
│   ├── iot_device/
│   │   ├── iot_device.ino         DHT11 telemetry + MQTT publish + HTTP login target
│   │   └── secrets.h              (gitignored) real Wi-Fi SSID/password
│   └── wifi_test/
│       ├── wifi_test.ino          quick Wi-Fi connectivity test (prints the device IP)
│       └── secrets.h              (gitignored) real Wi-Fi SSID/password
│
├── attacks/                  Kali attack scripts (zsh) + wordlists/payloads
│   ├── logrun.zsh  normal_traffic.zsh  telnet_brute.zsh  pass_camera_page.zsh
│   ├── sql_injection_script.zsh  block_test.zsh  attacks_script.zsh
│   └── userlist.txt  passlist.txt  injection_payloads.txt  xss_payloads.txt
│
├── models/                   committed: ids_model.joblib + metrics.json + model_comparison.csv
├── data/
│   ├── raw/        (gitignored) Train_Test_Network.csv (TON_IoT CSV), 
│   │                eve.json, cowrie.json, camera.log, attack_log.csv
│   ├── interim/    (gitignored) lab_labeled.csv, reconstructed_windows_auto.csv, ton_iot_clean.scv
│   └── processed/  (gitignored) train.csv, test.csv, schema.json
│
└── docs/
    ├── architecture.png      topology / wiring diagram
    └── report.pdf            final report
```

> Code lives on four machines in the lab (workstation, gateway, honeypot, Kali, server).
> Gather each machine's files into this one tree before committing. See
> [Assembling the repo](#assembling-the-repo).

## Getting the data

The TON_IoT dataset is **not** included (it is large and externally licensed). Download
`Train_Test_Network.csv` from the UNSW TON_IoT page and place it in `data/raw/`, then
run the notebooks in order. The lab captures (`eve.json`) are regenerated by running the
attacks; the labeled attack log is in `data/lab/attack_log.csv`.

## Setup

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

Run the notebooks `01 → 04` to produce `models/ids_model.joblib` (already committed, so
you can skip straight to running the gateway if you only want the live demo).

## Running the live detection

On the **gateway** (inside the project root):

```bash
# detect + auto-isolate + per-alert SHAP, tailing the live Suricata log
sudo .venv-gw/bin/python gateway/detector.py \
    --eve /var/log/suricata/eve.json --follow --isolate --explain

# attack dashboard (separate terminal)
.venv-gw/bin/python gateway/dashboard.py --port 8080      # http://<gateway>:8080/
```

On the **iot-server** (`192.168.50.30`): real broker + telemetry dashboard:

```bash
python3 iot-server/temp_dashboard.py                      # http://<server>:8081/
python3 iot-server/sim_sensor.py                          # fake sensor (until the ESP32 is up)
```

From **Kali**, generate attacks (e.g. `cd attacks && ./sql_injection_script.zsh injection_payloads.txt`)
and watch the detector flag, explain, and isolate.

## Results (held-out test set)

| metric | value |
|---|---|
| XGBoost macro-F1 (full test) | **0.940** |
| macro-F1 on held-out lab flows | 0.903 |
| transfer (TON_IoT-only → lab) | 0.258 → **0.781** with lab data |
| false-alarm rate on normal traffic | ~1% per flow |
| single-flow latency (XGBoost) | ~2 ms |

Top SHAP features: `src_bytes`, `duration`, `dst_bytes`, `src_pkts`. The detector is a
flow size-and-timing behaviour model. See notebook 04, section 12 for the full explanation.

## Ethics & safety

This project runs in an **isolated VirtualBox lab** on host-only / internal networks with
no route to the internet or any third party. The attack scripts and wordlists are for use
**only** against the lab's own honeypots and devices. Do not run them against systems you
do not own or have explicit permission to test.

## Assembling the repo

Collect each machine's files into this tree before the first commit:
`notebooks/`, `config.py`, `features.py`, `models/` (workstation) ·
`gateway/` (gateway) · `honeypot/` (honeypot) · `iot-server/` (server) ·
`attacks/` (Kali) · `esp32/` (workstation / Arduino).
