/*
 * IoT device (ESP32-WROOM-32) for the IDS lab.
 *
 *  - Reads a DHT11 (temperature + humidity) and publishes both over MQTT to the
 *    REAL broker (iot-server .30).  Set USE_DHT 0 to fall back to simulated values.
 *  - Runs a tiny HTTP "login" server on port 80 -> the attack target for Kali.
 *
 * Networking trick: the ESP32 takes a STATIC IP and uses the IDS GATEWAY VM as its
 * default gateway (not the physical router). So all of its off-LAN traffic -- the
 * telemetry to the broker and its replies to attacks -- flows through the gateway,
 * where Suricata and the detector see it. The physical router is just the Wi-Fi AP.
 *
 * Library: PubSubClient (by Nick O'Leary) -- install via the Library Manager.
 * Board:   "NodeMCU-32S".
 *
 * DHT11 wiring: VCC->3.3V, DATA->GPIO4, GND->GND.
 */
#include <WiFi.h>
#include <PubSubClient.h>
#include <WebServer.h>
#include <DHT.h>
#include "secrets.h"

const char* SSID = WIFI_SSID;
const char* PASS = WIFI_PASS;

IPAddress local_IP(192, 168, 0, 135);   // ESP_IP    : the ESP32's fixed address
IPAddress gateway (192, 168, 0, 159);   // GW_LAN_IP : the gateway VM (enp0s10)
IPAddress subnet  (255, 255, 255, 0);   // /24
IPAddress dns     (192, 168, 0, 1);     // ROUTER_IP : for DNS (broker is reached by IP)
// ─────────────────────────────────────────

// Sensor
#define USE_DHT 1            // 1 = real DHT11, 0 = simulated
#define DHTPIN  4            // DHT11 DATA pin
#define DHTTYPE DHT11
DHT dht(DHTPIN, DHTTYPE);

// Real MQTT broker on the iot-lab network (iot-server VM)
const char* MQTT_BROKER = "192.168.50.30";
const int   MQTT_PORT   = 1883;
const char* TOPIC_TEMP  = "home/sensor/esp32/temp";
const char* TOPIC_HUM   = "home/sensor/esp32/humidity";
const char* CLIENT_ID   = "esp32-sensor";

WiFiClient   net;
PubSubClient mqtt(net);
WebServer    server(80);


float lastTemp = 23.0, lastHum = 50.0;   // keep last good reading

void readSensor(float& temp, float& hum) {
#if USE_DHT
  float t = dht.readTemperature();       // Celsius
  float h = dht.readHumidity();
  if (!isnan(t)) lastTemp = t;           // DHT reads can fail; keep the last good one
  if (!isnan(h)) lastHum = h;
#else
  lastTemp += random(-40, 41) / 100.0;   // simulated drift
  if (lastTemp < 18) lastTemp = 18; if (lastTemp > 30) lastTemp = 30;
  lastHum  += random(-100, 101) / 100.0;
  if (lastHum < 30) lastHum = 30; if (lastHum > 70) lastHum = 70;
#endif
  temp = lastTemp;
  hum  = lastHum;
}

// The HTTP "login" page is the attack surface (always 401, nothing really logs in).
void handleLogin() {
  server.send(401, "text/html", "<h3>401 Unauthorized</h3>");
}

void connectWiFi() {
  WiFi.mode(WIFI_STA);
  if (!WiFi.config(local_IP, gateway, subnet, dns)) Serial.println("WiFi.config failed");
  WiFi.begin(SSID, PASS);
  Serial.print("WiFi");
  while (WiFi.status() != WL_CONNECTED) { delay(400); Serial.print("."); }
  Serial.print(" connected, IP = ");
  Serial.println(WiFi.localIP());
}

void connectMQTT() {
  while (!mqtt.connected()) {
    Serial.print("MQTT -> ");
    Serial.print(MQTT_BROKER);
    if (mqtt.connect(CLIENT_ID)) {
      Serial.println(" : connected");
    } else {
      Serial.printf(" : failed rc=%d (retry)\n", mqtt.state());
      delay(1500);
    }
  }
}

void setup() {
  Serial.begin(115200);
  delay(300);
#if USE_DHT
  dht.begin();
#endif
  connectWiFi();
  mqtt.setServer(MQTT_BROKER, MQTT_PORT);
  server.on("/", handleLogin);
  server.on("/login", handleLogin);
  server.begin();
  Serial.println("HTTP target on port 80 ready");
}

unsigned long lastPub = 0;
void loop() {
  if (WiFi.status() != WL_CONNECTED) connectWiFi();
  if (!mqtt.connected()) connectMQTT();
  mqtt.loop();
  server.handleClient();

  if (millis() - lastPub > 5000) {       // publish every 5 s (DHT11 max ~1 Hz, so fine)
    lastPub = millis();
    float t, h;
    readSensor(t, h);
    char bt[8], bh[8];
    dtostrf(t, 0, 1, bt);                // e.g. "23.6"
    dtostrf(h, 0, 1, bh);
    mqtt.publish(TOPIC_TEMP, bt);
    mqtt.publish(TOPIC_HUM, bh);
    Serial.printf("published temp=%s C  hum=%s %%\n", bt, bh);
  }
}
