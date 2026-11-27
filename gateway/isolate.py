#!/usr/bin/env python3
"""
Automatic isolation via the gateway firewall.

When the detector escalates an IP to HIGH, it calls block() here, which inserts an
iptables rule dropping that IP's forwarded traffic, so the gateway stops relaying
its packets between the lab networks. Each block is recorded with an expiry time and
removed automatically after it, so a short burst does not isolate a host forever.

The gateway's own addresses and the honeypot are protected by default, so the
response never cuts off the gateway or the device under test. To demonstrate
isolating a *compromised* device instead of the attacker, remove it from the
protected set (detector.py --protect, or PROTECTED_IPS below).

Can also be used by hand:
    sudo python gateway/isolate.py --list
    sudo python gateway/isolate.py --block 192.168.60.10
    sudo python gateway/isolate.py --unblock 192.168.60.10
    sudo python gateway/isolate.py --flush          # remove every rule we added
Add --dry-run to print the iptables commands without running them.
"""
import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

CHAIN = "FORWARD"                 # the gateway forwards between the two lab networks
COMMENT = "iot-ids-isolate"       # tags our rules so we never touch others
STATE = Path(__file__).resolve().parent / "blocked.json"

# Never block these (gateway interfaces + honeypot). Override with detector.py --protect.
PROTECTED_IPS = {"192.168.50.1", "192.168.60.1", "192.168.50.20", "192.168.0.159" , "192.168.0.1", "127.0.0.1"}


def _iptables(op, ip, dry):
    """Run one iptables rule operation. op is '-I', '-D' or '-C'."""
    args = ["iptables", op, CHAIN]
    if op == "-I":
        args += ["1"]                                  # insert at the top
    args += ["-s", ip, "-m", "comment", "--comment", COMMENT, "-j", "DROP"]
    if dry:
        print("[dry-run]", " ".join(args))
        return 0
    return subprocess.run(args, capture_output=True, text=True).returncode


def _load():
    if STATE.exists():
        try:
            return json.loads(STATE.read_text())
        except json.JSONDecodeError:
            return {}
    return {}


def _save(state):
    STATE.write_text(json.dumps(state, indent=2))


def is_blocked(ip, dry=False):
    return _iptables("-C", ip, dry) == 0 if not dry else ip in _load()


def block(ip, seconds=120, dry=False):
    """Insert a DROP rule for ip (idempotent) and record its expiry. Returns True if newly blocked."""
    if ip in PROTECTED_IPS:
        print(f"[isolate] refusing to block protected IP {ip}")
        return False
    if dry:
        _iptables("-I", ip, True)
        print(f"[ISOLATE] (dry-run) would block {ip} for {seconds}s")
        return True
    already = _iptables("-C", ip, False) == 0
    if not already:
        _iptables("-I", ip, False)
    state = _load()
    state[ip] = {"blocked_at": time.time(), "expires_at": time.time() + seconds}
    _save(state)
    print(f"[ISOLATE] blocked {ip} for {seconds}s"
          + (" (refreshed expiry)" if already else ""))
    return not already


def unblock(ip, dry=False):
    """Remove every DROP rule we inserted for ip and drop it from the state file."""
    if dry:
        _iptables("-D", ip, True)
        print(f"[isolate] (dry-run) would unblock {ip}")
        return True
    removed = 0
    while _iptables("-C", ip, False) == 0:             # delete duplicates too
        _iptables("-D", ip, False)
        removed += 1
    state = _load()
    state.pop(ip, None)
    _save(state)
    if removed:
        print(f"[isolate] unblocked {ip}")
    return removed > 0


def expire_due(dry=False):
    """Unblock every IP whose timer has passed. Call this periodically from the detector."""
    now = time.time()
    for ip, info in list(_load().items()):
        if now >= info["expires_at"]:
            unblock(ip, dry)


def list_blocked():
    state = _load()
    if not state:
        print("no IPs currently isolated")
        return
    now = time.time()
    print(f"{'IP':16s} {'remaining':>10s}")
    for ip, info in state.items():
        print(f"{ip:16s} {max(0, info['expires_at'] - now):>9.0f}s")


def flush(dry=False):
    for ip in list(_load()):
        unblock(ip, dry)
    print("[isolate] all iot-ids rules removed")


def main():
    ap = argparse.ArgumentParser(description="Gateway firewall isolation")
    ap.add_argument("--block"); ap.add_argument("--unblock")
    ap.add_argument("--seconds", type=int, default=120)
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--flush", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    if a.list:
        list_blocked()
    elif a.flush:
        flush(a.dry_run)
    elif a.block:
        block(a.block, a.seconds, a.dry_run)
    elif a.unblock:
        unblock(a.unblock, a.dry_run)
    else:
        ap.print_help()


if __name__ == "__main__":
    main()
