# Honeypot

Three Docker containers on the honeypot VM (`192.168.50.20`) imitate a vulnerable IoT device.
They were started with plain `docker run` (no compose).

| container | image | port(s) | role |
|---|---|---|---|
| `camera-honeypot` | `nginx` | 80 | fake IP-camera web login |
| `mqtt-honeypot` | `eclipse-mosquitto` | 1883 | exposed MQTT broker (bait) |
| `cowrie` | `cowrie/cowrie` | 2222 (SSH), 2223 (Telnet) | SSH/Telnet honeypot |

Only **nginx** and **mosquitto** use custom configs (committed in this folder). **Cowrie** runs
with its image defaults; its logs/config live in Docker-managed volumes.

## Host layout (on the honeypot VM)

```
/home/honeypot/
├── camera/
│   ├── default.conf          → /etc/nginx/conf.d/default.conf      (committed)
│   ├── html/index.html       → /usr/share/nginx/html               (committed)
│   └── log/                   → /var/log/nginx          (runtime — not committed)
└── mqtt/
    ├── config/mosquitto.conf  → /mosquitto/config/mosquitto.conf   (committed)
    ├── data/                  → /mosquitto/data         (runtime — not committed)
    └── log/                   → /mosquitto/log          (runtime — not committed)

# cowrie: logs/config in Docker named volumes (cowrie-logs, …), image defaults
```

## Recreate the containers

Put the committed configs under `/home/honeypot/` on the VM (paths above), create the runtime
dirs for the bind mounts, then run the three containers:

```bash
# 0. runtime dirs for the bind mounts
mkdir -p /home/honeypot/camera/log /home/honeypot/mqtt/data /home/honeypot/mqtt/log

# 1. fake IP camera (nginx)
docker run -d --name camera-honeypot \
  -p 80:80 \
  -v /home/honeypot/camera/default.conf:/etc/nginx/conf.d/default.conf:ro \
  -v /home/honeypot/camera/html:/usr/share/nginx/html:ro \
  -v /home/honeypot/camera/log:/var/log/nginx \
  nginx

# 2. exposed MQTT broker bait (mosquitto)
docker run -d --name mqtt-honeypot \
  -p 1883:1883 \
  -v /home/honeypot/mqtt/config/mosquitto.conf:/mosquitto/config/mosquitto.conf \
  -v /home/honeypot/mqtt/data:/mosquitto/data \
  -v /home/honeypot/mqtt/log:/mosquitto/log \
  eclipse-mosquitto

# 3. SSH/Telnet honeypot (cowrie)
docker run -d --name cowrie \
  -p 2222:2222 -p 2223:2223 \
  -v cowrie-logs:/cowrie/cowrie-git/var/log/cowrie \
  cowrie/cowrie
```

Add `--restart unless-stopped` to any container to survive a reboot (optional — the originals
didn't set a restart policy).

Published ports make the services reachable on the honeypot's lab IP: the camera at
`192.168.50.20:80`, the broker at `:1883`, and Cowrie on `:2222` (SSH) / `:2223` (Telnet).
If you want attackers to hit standard ports, add a host redirect (e.g. iptables `22→2222`,
`23→2223`).

## Files committed in this folder

```
honeypot/
├── README.md               (this file)
├── camera/
│   ├── default.conf
│   └── html/index.html
└── mqtt/
    └── mosquitto.conf       ← copy of /home/honeypot/mqtt/config/mosquitto.conf
```
