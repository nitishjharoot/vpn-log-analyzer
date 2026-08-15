"""
Parses VPN connection logs into structured events.

Note on the log format: this parses a simplified line format modeled
after what real VPN servers (OpenVPN, WireGuard-adjacent tooling) log —
timestamp, event type, username, source IP, bytes transferred, session
duration — rather than OpenVPN's exact, more verbose native log syntax.
I designed it this way deliberately so the parser and detection logic
stay the focus rather than reverse-engineering every OpenVPN log
variant. The format is documented below and in the README.

Log line format:
  {timestamp} {event} user={username} ip={ip} [bytes_sent={n}] [bytes_recv={n}] [duration={seconds}]

Events: CONNECT, DISCONNECT, AUTH_FAIL
"""

import re
from dataclasses import dataclass
from datetime import datetime


@dataclass
class VPNEvent:
    timestamp: datetime
    event: str          # CONNECT, DISCONNECT, AUTH_FAIL
    username: str
    ip: str
    bytes_sent: int = 0
    bytes_recv: int = 0
    duration_sec: int = 0
    raw_line: str = ""


LINE_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+"
    r"(?P<event>CONNECT|DISCONNECT|AUTH_FAIL)\s+"
    r"user=(?P<user>\S+)\s+ip=(?P<ip>[\d.]+)"
    r"(?:\s+bytes_sent=(?P<sent>\d+))?"
    r"(?:\s+bytes_recv=(?P<recv>\d+))?"
    r"(?:\s+duration=(?P<duration>\d+))?"
)


def parse_line(line: str) -> VPNEvent | None:
    line = line.strip()
    if not line:
        return None

    m = LINE_RE.match(line)
    if not m:
        return None

    try:
        ts = datetime.strptime(m.group("ts"), "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None

    return VPNEvent(
        timestamp=ts,
        event=m.group("event"),
        username=m.group("user"),
        ip=m.group("ip"),
        bytes_sent=int(m.group("sent") or 0),
        bytes_recv=int(m.group("recv") or 0),
        duration_sec=int(m.group("duration") or 0),
        raw_line=line,
    )


def parse_file(path: str) -> list[VPNEvent]:
    events = []
    with open(path, "r", errors="replace") as f:
        for line in f:
            evt = parse_line(line)
            if evt:
                events.append(evt)
    return events
