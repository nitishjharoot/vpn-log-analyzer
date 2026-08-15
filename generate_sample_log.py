"""
Generates a synthetic VPN log for testing/demo — no real VPN infrastructure
needed. Plants one instance of each anomaly the detectors look for:
impossible travel, an auth brute-force burst, a long session, a large
upload, and some off-hours connections, alongside normal background
traffic so the detectors have to actually distinguish signal from noise.
"""

import random
from datetime import datetime, timedelta

NORMAL_USERS = ["nitish.jha", "dev.raj", "ops.priya", "intern.sam"]
NORMAL_IPS = ["203.0.113.10", "203.0.113.11", "203.0.113.12", "203.0.113.13"]


def _fmt(ts: datetime) -> str:
    return ts.strftime("%Y-%m-%d %H:%M:%S")


def write_log(path: str, seed: int = 42):
    random.seed(seed)
    lines = []
    base = datetime(2026, 3, 14, 6, 0, 0)

    # normal daytime connect/disconnect pairs, unremarkable durations/volumes
    t = base
    for _ in range(15):
        t += timedelta(minutes=random.randint(15, 90))
        user = random.choice(NORMAL_USERS)
        ip = random.choice(NORMAL_IPS)
        duration = random.randint(600, 7200)  # 10min - 2hr
        sent = random.randint(1_000_000, 50_000_000)  # 1-50MB
        recv = random.randint(1_000_000, 80_000_000)
        lines.append(f"{_fmt(t)} CONNECT user={user} ip={ip}")
        disc = t + timedelta(seconds=duration)
        lines.append(f"{_fmt(disc)} DISCONNECT user={user} ip={ip} bytes_sent={sent} bytes_recv={recv} duration={duration}")

    # impossible travel: nitish.jha connects from one IP, then a wildly
    # different IP 6 minutes later — too fast to be a real location change
    t = base + timedelta(hours=3)
    lines.append(f"{_fmt(t)} CONNECT user=nitish.jha ip=203.0.113.10")
    t2 = t + timedelta(minutes=6)
    lines.append(f"{_fmt(t2)} CONNECT user=nitish.jha ip=198.51.100.77")

    # auth brute force: repeated failures from one external IP against
    # a couple of accounts, all within a couple minutes
    attacker_ip = "192.0.2.55"
    t = base + timedelta(hours=5)
    for i in range(7):
        t += timedelta(seconds=random.randint(10, 25))
        user = random.choice(["dev.raj", "ops.priya", "admin"])
        lines.append(f"{_fmt(t)} AUTH_FAIL user={user} ip={attacker_ip}")

    # a long-running session (14 hours — past the 12h threshold)
    t = base + timedelta(hours=1)
    lines.append(f"{_fmt(t)} CONNECT user=ops.priya ip=203.0.113.11")
    disc = t + timedelta(hours=14)
    lines.append(f"{_fmt(disc)} DISCONNECT user=ops.priya ip=203.0.113.11 bytes_sent=5000000 bytes_recv=8000000 duration={14*3600}")

    # a large upload (600MB — past the 500MB threshold)
    t = base + timedelta(hours=7)
    lines.append(f"{_fmt(t)} CONNECT user=intern.sam ip=203.0.113.13")
    disc = t + timedelta(minutes=40)
    big_upload = 600 * 1024 * 1024
    lines.append(f"{_fmt(disc)} DISCONNECT user=intern.sam ip=203.0.113.13 bytes_sent={big_upload} bytes_recv=2000000 duration=2400")

    # a couple of off-hours connections (2-4am)
    for hour_offset in [20, 22]:  # relative hours from base (6am), landing at 2am and 4am next "day" conceptually
        t = base + timedelta(hours=hour_offset)
        user = random.choice(NORMAL_USERS)
        lines.append(f"{_fmt(t)} CONNECT user={user} ip={random.choice(NORMAL_IPS)}")

    lines.sort()  # chronological order, like a real log file

    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")

    print(f"wrote {len(lines)} log lines to {path}")


if __name__ == "__main__":
    write_log("sample_logs/vpn.log.sample")
