# IoT Security Best-Practices Guide

This short guide collects the practical hardening measures that follow from this
project. Each one is tied to something the laboratory actually showed: the honeypot
recorded which weaknesses attackers go for first, and the detector showed which
network behaviour gives an attack away. It is aimed at whoever deploys or
administers the kind of small IoT device studied here.

### Change default credentials
The honeypot logged hundreds of login attempts against the fake camera and the
SSH/Telnet service, almost all using well-known default pairs such as `admin/admin`
and `root/root`. Default or empty credentials are the single easiest way in, so
change them before a device goes on any network, and make the device refuse to
operate until they are changed.

### Disable unused services and close ports
Scanning was by far the most frequent activity the detector saw, and every open
port is a target. Turn Telnet off completely and limit management to SSH with
key-based authentication. Expose only the ports a device genuinely needs.

### Segment and isolate the IoT network
In the lab the IoT devices, the gateway and the attacker sat on separate networks,
with all device traffic forced through the gateway. On a real network, put IoT
devices on their own VLAN or subnet, separated from personal computers, so one
compromised device cannot reach the rest of the network and can be contained at the
gateway.

### Keep firmware and dependencies updated
Many IoT compromises exploit known, already-patched vulnerabilities. Update firmware
and device libraries regularly, and retire devices that no longer receive security
updates rather than leaving them online.

### Secure the MQTT broker and management interfaces
The project ran an open bait broker on purpose, and it attracted unauthenticated
connections immediately. A real broker should require authentication, restrict
topics per client, and use TLS so telemetry and commands cannot be read or injected
on the path. Serve web management interfaces over HTTPS and never leave them on a
default page or password.

### Monitor traffic and keep an audit trail
The core of this project is that a gateway can watch flow records and flag abnormal
behaviour in real time. Even a lightweight monitor that logs connections and alerts
on scanning or brute-force patterns gives an administrator the visibility most
consumer IoT setups lack.

### Contain automatically, but reversibly
When the detector escalated an attack it installed a firewall block that expires on
its own. Isolate a misbehaving device quickly to limit damage, but make the action
reversible and logged so a false positive does not permanently disable a legitimate
device.

### Apply least privilege and protect captured data
Run device accounts and services with the minimum rights they need. Traffic logs and
capture files can contain addresses and metadata, so keep them access-controlled,
retain them only as long as needed, and do not share them outside the team.
