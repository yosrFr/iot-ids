#!/usr/bin/env python3
"""
Fake ESP32 temperature sensor.

Publishes a realistic random-walk temperature to the real broker every few
seconds, using the already-installed `mosquitto_pub` (no pip packages). Use it
to test the broker + dashboard before the physical ESP32 arrives. The ESP32
firmware publishes to the exact same topic, so you can swap it in later with
no changes on the server.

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
TOPIC = "home/sensor/esp32/temp"
INTERVAL = 2.0   # seconds between readings

temp = 23.0
print(f"Simulated ESP32 -> publishing to {TOPIC} on {BROKER} every {INTERVAL}s "
      f"(Ctrl+C to stop)")
try:
    while True:
        temp += random.uniform(-0.4, 0.4)      # gentle drift
        temp = max(18.0, min(30.0, temp))       # clamp to a sane room range
        value = f"{temp:.1f}"
        subprocess.run(
            ["mosquitto_pub", "-h", BROKER, "-t", TOPIC, "-m", value],
            check=False,
        )
        print(f"published {value} °C")
        time.sleep(INTERVAL)
except KeyboardInterrupt:
    print("\nstopped")
