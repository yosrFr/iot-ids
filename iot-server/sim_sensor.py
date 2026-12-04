#!/usr/bin/env python3
"""
Fake ESP32 temperature + humidity sensor.

Publishes a realistic random-walk temperature and humidity to the real broker
every few seconds, using the already-installed `mosquitto_pub` (no pip packages).
Use it to test the broker + dashboard before the physical ESP32 arrives. The
ESP32 firmware publishes to the exact same topics, so you can swap it in later
with no changes on the server.

Run on the server itself:
    python3 sim_sensor.py
Run from another lab machine (e.g. Kali), pointing at the server:
    python3 sim_sensor.py 192.168.50.30
"""

import subprocess
import sys
import random
import time

BROKER = sys.argv[1] if len(sys.argv) > 1 else "localhost"
TEMP_TOPIC = "home/sensor/esp32/temp"
HUM_TOPIC = "home/sensor/esp32/humidity"
INTERVAL = 2.0   # seconds between readings

temp = 23.0
hum = 50.0
print(f"Simulated ESP32 -> publishing temp + humidity on {BROKER} every {INTERVAL}s "
      f"(Ctrl+C to stop)")


def publish(topic, value):
    subprocess.run(
        ["mosquitto_pub", "-h", BROKER, "-t", topic, "-m", value],
        check=False,
    )


try:
    while True:
        temp += random.uniform(-0.4, 0.4)       # gentle drift
        temp = max(18.0, min(30.0, temp))        # clamp to a sane room range
        hum += random.uniform(-1.5, 1.5)         # gentle drift
        hum = max(30.0, min(70.0, hum))          # clamp to a sane indoor range

        t_val = f"{temp:.1f}"
        h_val = f"{hum:.1f}"
        publish(TEMP_TOPIC, t_val)
        publish(HUM_TOPIC, h_val)
        print(f"published {t_val} °C , {h_val} %")
        time.sleep(INTERVAL)
except KeyboardInterrupt:
    print("\nstopped")