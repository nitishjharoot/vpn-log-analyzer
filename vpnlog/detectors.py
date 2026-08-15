"""
Detection rules over parsed VPN events. Kept as separate small functions
(same pattern I've used elsewhere) rather than one big analyze() blob,
so each rule is independently testable and it's obvious which detector
fired on a given alert.
"""

from collections import defaultdict
from dataclasses import dataclass
from datetime import timedelta


@dataclass
class Alert:
    rule: str
    severity: str  # low, medium, high
    username: str
    detail: str


def detect_impossible_travel(events: list, max_plausible_kmh: int = 900) -> list[Alert]:
    """Flags a user connecting from two different IPs close enough in
    time that traveling between the two implied locations wouldn't be
    physically plausible — the VPN equivalent of the classic 'impossible
    travel' SIEM rule for cloud logins. We don't have real geo-distance
    here (no IP geolocation dependency), so this uses a simpler, honest
    proxy: two different source IPs for the same user within a window
    too short to plausibly represent two different networks a person
    legitimately switched between (e.g. home wifi to mobile data)."""
    connects = sorted((e for e in events if e.event == "CONNECT"), key=lambda e: e.timestamp)

    by_user = defaultdict(list)
    for e in connects:
        by_user[e.username].append(e)

    alerts = []
    for user, user_events in by_user.items():
        for i in range(1, len(user_events)):
            prev, curr = user_events[i - 1], user_events[i]
            if prev.ip == curr.ip:
                continue
            gap = curr.timestamp - prev.timestamp
            if gap <= timedelta(minutes=10):
                alerts.append(Alert(
                    rule="impossible_travel",
                    severity="high",
                    username=user,
                    detail=f"connected from {prev.ip} then {curr.ip} only {int(gap.total_seconds()/60)} min apart — "
                           f"implausible for two genuinely different networks/locations",
                ))

    return alerts


def detect_auth_brute_force(events: list, threshold: int = 5, window_minutes: int = 5) -> list[Alert]:
    """Sliding-window brute-force detection on AUTH_FAIL events, same
    technique as SSH log brute-force detection — grouped by source IP
    here since a credential-stuffing attempt against a VPN gateway is
    usually one IP trying many usernames, or many attempts against one."""
    fails = sorted((e for e in events if e.event == "AUTH_FAIL"), key=lambda e: e.timestamp)

    by_ip = defaultdict(list)
    for e in fails:
        by_ip[e.ip].append(e)

    alerts = []
    window = timedelta(minutes=window_minutes)

    for ip, ip_events in by_ip.items():
        start = 0
        for end in range(len(ip_events)):
            while ip_events[end].timestamp - ip_events[start].timestamp > window:
                start += 1
            count = end - start + 1
            if count >= threshold:
                usernames = {e.username for e in ip_events[start:end + 1]}
                alerts.append(Alert(
                    rule="auth_brute_force",
                    severity="high" if count >= threshold * 2 else "medium",
                    username=", ".join(list(usernames)[:3]) + ("..." if len(usernames) > 3 else ""),
                    detail=f"{count} failed auth attempts from {ip} in {window_minutes}min against {len(usernames)} account(s)",
                ))
                break

    return alerts


def detect_long_sessions(events: list, threshold_hours: int = 12) -> list[Alert]:
    """Flags a DISCONNECT with an unusually long session duration —
    could be a forgotten open connection, or in the worst case an
    established foothold nobody's watching."""
    alerts = []
    for e in events:
        if e.event == "DISCONNECT" and e.duration_sec >= threshold_hours * 3600:
            hours = round(e.duration_sec / 3600, 1)
            alerts.append(Alert(
                rule="long_session",
                severity="low",
                username=e.username,
                detail=f"session from {e.ip} lasted {hours}h — worth confirming this was expected",
            ))
    return alerts


def detect_large_transfers(events: list, threshold_mb: int = 500) -> list[Alert]:
    """Flags sessions with an unusually large amount of data sent
    (bytes_sent — i.e. uploaded *from* the client, which is the
    direction that matters for exfiltration concerns)."""
    alerts = []
    threshold_bytes = threshold_mb * 1024 * 1024
    for e in events:
        if e.event == "DISCONNECT" and e.bytes_sent >= threshold_bytes:
            mb = round(e.bytes_sent / (1024 * 1024))
            alerts.append(Alert(
                rule="large_transfer",
                severity="medium",
                username=e.username,
                detail=f"uploaded {mb}MB in one session from {e.ip} — worth confirming this was expected",
            ))
    return alerts


def detect_off_hours(events: list, quiet_start_hour: int = 22, quiet_end_hour: int = 6) -> list[Alert]:
    """Low-severity baseline anomaly: connections outside typical
    working hours. Not inherently suspicious on its own — plenty of
    legitimate reasons to connect at 2am — but worth surfacing as
    context alongside the higher-confidence rules above."""
    alerts = []
    for e in events:
        if e.event != "CONNECT":
            continue
        hour = e.timestamp.hour
        if hour >= quiet_start_hour or hour < quiet_end_hour:
            alerts.append(Alert(
                rule="off_hours_connection",
                severity="low",
                username=e.username,
                detail=f"connected at {e.timestamp.strftime('%H:%M')} from {e.ip} — outside typical hours",
            ))
    return alerts


def run_all_detectors(events: list, **kwargs) -> list[Alert]:
    alerts = []
    alerts += detect_impossible_travel(events)
    alerts += detect_auth_brute_force(events)
    alerts += detect_long_sessions(events)
    alerts += detect_large_transfers(events)
    alerts += detect_off_hours(events)

    severity_rank = {"high": 0, "medium": 1, "low": 2}
    return sorted(alerts, key=lambda a: severity_rank.get(a.severity, 3))
