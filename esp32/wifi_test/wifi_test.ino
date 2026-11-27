#include <WiFi.h>
#include "secrets.h"

const char* SSID = WIFI_SSID;
const char* PASS = WIFI_PASS;

void setup() {
  Serial.begin(115200);
  delay(500);
  WiFi.mode(WIFI_STA);
  WiFi.begin(SSID, PASS);
  Serial.print("Connecting");
  while (WiFi.status() != WL_CONNECTED) { delay(500); Serial.print("."); }
  Serial.println();
  Serial.print("Connected! IP = ");
  Serial.println(WiFi.localIP());
}

void loop() {
  Serial.print("alive, IP = ");
  Serial.println(WiFi.localIP());
  delay(5000);
}