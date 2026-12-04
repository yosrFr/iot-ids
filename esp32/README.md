# ESP32 IoT device

The ESP32-WROOM-32 is the lab's real IoT device. It plays two roles:

- **Legitimate sensor** : reads a DHT11 (temperature + humidity) and publishes over MQTT to the
  real broker on the iot-server (`192.168.50.30`).
- **Attack target** : serves a fake HTTP login on port 80 for Kali to attack.

Its default gateway is set to the **IDS gateway VM** (not the Wi-Fi router), so all of its
traffic (telemetry and attack replies) crosses the gateway, where Suricata and the detector see it.

## Sketches

| folder | what it is                                                   |
|---|--------------------------------------------------------------|
| `iot_device/` | the device firmware.  **Flash this one**                     |
| `wifi_test/`  | a throwaway connectivity test: joins Wi-Fi and prints its IP |

Each sketch lives in a folder of the same name (an Arduino requirement).

## One-time Arduino setup

1. **ESP32 board package** : Preferences → *Additional Boards Manager URLs*:
   `https://espressif.github.io/arduino-esp32/package_esp32_index.json`, then Boards Manager →
   install **"esp32 by Espressif Systems"**.
2. **Libraries** (Manage Libraries): **PubSubClient** (Nick O'Leary), **DHT sensor library**
   (Adafruit) + **Adafruit Unified Sensor**.
3. **Board:** Tools → Board → **"NodeMCU-32S"**. **Port:** the CP210x COM port.
4. If no COM port appears, install the Silicon Labs **CP210x** USB-UART driver.

## Credentials (`secrets.h`)

Wi-Fi credentials are kept out of git. In `iot_device/` and `wifi_test/`:
`secrets.h` is gitignored. Arduino needs `secrets.h` in the same folder as the `.ino`.

## DHT11 wiring

- **VCC → 3.3V**, **DATA → GPIO4**, **GND → GND**.
- Set `USE_DHT 0` in the sketch to publish **simulated** values instead (no sensor needed).

## Network config (in `iot_device.ino`)

The device uses a **static IP** and points its **gateway at the IDS gateway VM**:
```cpp
IPAddress local_IP(192,168,0,135);   // the ESP32
IPAddress gateway (192,168,0,159);   // the gateway VM (NOT the router)
IPAddress dns     (192,168,0,1);     // the router
// broker 192.168.50.30:1883, topics: home/sensor/esp32/temp and .../humidity
```
Adjust these to match your network.

## Flash and verify

1. Open `iot_device/iot_device.ino`, create `secrets.h`, wire the DHT11, click **Upload**
   (hold **BOOT** if it stalls on `Connecting....`).
2. Serial Monitor @ **115200**:
   ```
   WiFi connected, IP = 192.168.0.135
   MQTT -> 192.168.50.30 : connected
   published temp=24.3 C  hum=41.0 %
   ```
3. On the iot-server, confirm the data lands:
   ```bash
   mosquitto_sub -h localhost -t 'home/sensor/esp32/#' -v
   ```
   and watch the temperature and humidity dashboard at `http://<iot-server>:8081/`.

The gateway routing, firewall, and Suricata changes that let the device reach the broker and be
attacked are documented in the main project README / status.