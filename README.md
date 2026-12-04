# IoT Honeypot + ML Intrusion Detection on a Gateway

An isolated lab that imitates vulnerable IoT devices, lures and generates attacks,
and detects them in real time on the gateway with a machine-learning model trained
on the public **TON_IoT** dataset plus traffic captured in the lab. Flagged devices
are automatically isolated by the firewall, and every alert is explained with SHAP.

> University project : _Honeypot IoT et détection d'intrusion par IA sur passerelle_.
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
  and a separate temperature and humidity dashboard for the legitimate device telemetry.
- **Explainability (SHAP)**: global + per-alert explanations in the notebook (report),
  and a live `why:` on every gateway alert.
- **Real device**: an ESP32 publishes temperature and humidity over Wi-Fi through the gateway to the
  real broker, and doubles as an attack target.

## Architecture

![Network topology](docs/architecture.png)

The gateway sits between three subnets: **iot-attack** (`192.168.60.0/24`, Kali),
**iot-lab** (`192.168.50.0/24`, honeypot + iot-server), and the **Wi-Fi LAN**
(`192.168.0.0/24`, a physical router with the ESP32 at `.135`). It routes between
them with `iptables` and runs Suricata, the detector, the isolation logic, and the
attack dashboard.

Every device-to-service flow crosses the gateway, so Suricata and the detector see
all of it, legitimate telemetry and attacks alike.

> The gateway run here as a Debian VM. It
> uses only standard Linux networking (NetworkManager, Suricata, iptables, Python),
> so the same setup runs unchanged on a Raspberry Pi.

## Hardware wiring (ESP32 + DHT11)

The ESP32 reads a **DHT11** temperature/humidity sensor. We used the **3-pin DHT11
module** (built-in pull-up resistor), wired to the board as follows:

| DHT11 module | ESP32 pin |
| ------------ | --------- |
| VCC / `+`    | 3V3       |
| DATA / `OUT` | GPIO4     |
| GND / `-`    | GND       |

See [`docs/wiring_diagram.png`](docs/wiring_diagram.png) for the schematic and
[`esp32/README.md`](esp32/README.md) for the full flashing runbook.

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
    ├── architecture.png       network topology diagram
    ├── wiring_diagram.png      ESP32 + DHT11 wiring (schéma de câblage)
    ├── hardening-guide.md      IoT security best-practices guide
    └── report.pdf              final report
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

| metric                             | value                           |
| ---------------------------------- | ------------------------------- |
| XGBoost macro-F1 (full test)       | **0.940**                       |
| macro-F1 on held-out lab flows     | 0.903                           |
| transfer (TON_IoT-only → lab)      | 0.258 → **0.918** with lab data |
| false-alarm rate on normal traffic | ~1% per flow                    |
| single-flow latency (XGBoost)      | a few ms per flow               |

Top SHAP features: `src_bytes`, `duration`, `dst_bytes`, `src_pkts`. The detector is a
flow size-and-timing behaviour model. See notebook 04, section 12 for the full explanation.

## Ethics & safety

This project runs in an **isolated VirtualBox lab** on host-only / internal networks with
no route to the internet or any third party. The attack scripts and wordlists are for use
**only** against the lab's own honeypots and devices. Do not run them against systems you
do not own or have explicit permission to test.

## IoT hardening guide

A short, practical guide to securing real IoT devices, drawn from what the lab
showed, is in [`docs/hardening-guide.md`](docs/hardening-guide.md) (also included as
an appendix in the report).

## Assembling the repo

Collect each machine's files into this tree before the first commit:
`notebooks/`, `config.py`, `features.py`, `models/` (workstation) ·
`gateway/` (gateway) · `honeypot/` (honeypot) · `iot-server/` (server) ·
`attacks/` (Kali) · `esp32/` (workstation / Arduino).
