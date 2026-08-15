import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from datetime import datetime, timedelta
from vpnlog.parser import parse_line
from vpnlog.detectors import (
    detect_impossible_travel, detect_auth_brute_force,
    detect_long_sessions, detect_large_transfers, detect_off_hours,
)


def test_parse_connect_line():
    line = "2026-03-14 09:00:00 CONNECT user=alice ip=10.0.0.5"
    evt = parse_line(line)
    assert evt.event == "CONNECT"
    assert evt.username == "alice"
    assert evt.ip == "10.0.0.5"


def test_parse_disconnect_line_with_bytes_and_duration():
    line = "2026-03-14 09:30:00 DISCONNECT user=alice ip=10.0.0.5 bytes_sent=1000 bytes_recv=2000 duration=1800"
    evt = parse_line(line)
    assert evt.bytes_sent == 1000
    assert evt.bytes_recv == 2000
    assert evt.duration_sec == 1800


def test_parse_auth_fail_line():
    line = "2026-03-14 09:00:00 AUTH_FAIL user=bob ip=203.0.113.1"
    evt = parse_line(line)
    assert evt.event == "AUTH_FAIL"


def test_parse_garbage_returns_none():
    assert parse_line("not a real log line") is None
    assert parse_line("") is None


def _mk(ts_str, event, user, ip, **kwargs):
    line = f"{ts_str} {event} user={user} ip={ip}"
    for k, v in kwargs.items():
        line += f" {k}={v}"
    return parse_line(line)


def test_impossible_travel_detected():
    e1 = _mk("2026-03-14 09:00:00", "CONNECT", "alice", "1.1.1.1")
    e2 = _mk("2026-03-14 09:05:00", "CONNECT", "alice", "2.2.2.2")
    alerts = detect_impossible_travel([e1, e2])
    assert len(alerts) == 1
    assert alerts[0].severity == "high"


def test_impossible_travel_not_flagged_same_ip():
    e1 = _mk("2026-03-14 09:00:00", "CONNECT", "alice", "1.1.1.1")
    e2 = _mk("2026-03-14 09:05:00", "CONNECT", "alice", "1.1.1.1")
    assert detect_impossible_travel([e1, e2]) == []


def test_impossible_travel_not_flagged_wide_gap():
    e1 = _mk("2026-03-14 09:00:00", "CONNECT", "alice", "1.1.1.1")
    e2 = _mk("2026-03-14 14:00:00", "CONNECT", "alice", "2.2.2.2")  # 5 hours later — plausible
    assert detect_impossible_travel([e1, e2]) == []


def test_auth_brute_force_detected():
    events = [_mk(f"2026-03-14 09:0{i}:00", "AUTH_FAIL", "victim", "9.9.9.9") for i in range(5)]
    alerts = detect_auth_brute_force(events, threshold=5, window_minutes=10)
    assert len(alerts) == 1


def test_auth_brute_force_not_flagged_below_threshold():
    events = [_mk(f"2026-03-14 09:0{i}:00", "AUTH_FAIL", "victim", "9.9.9.9") for i in range(3)]
    alerts = detect_auth_brute_force(events, threshold=5, window_minutes=10)
    assert alerts == []


def test_long_session_detected():
    evt = _mk("2026-03-14 09:00:00", "DISCONNECT", "alice", "1.1.1.1", duration=13 * 3600)
    alerts = detect_long_sessions([evt], threshold_hours=12)
    assert len(alerts) == 1


def test_long_session_not_flagged_normal_duration():
    evt = _mk("2026-03-14 09:00:00", "DISCONNECT", "alice", "1.1.1.1", duration=3600)
    assert detect_long_sessions([evt], threshold_hours=12) == []


def test_large_transfer_detected():
    evt = _mk("2026-03-14 09:00:00", "DISCONNECT", "alice", "1.1.1.1", bytes_sent=600 * 1024 * 1024)
    alerts = detect_large_transfers([evt], threshold_mb=500)
    assert len(alerts) == 1


def test_large_transfer_not_flagged_normal_volume():
    evt = _mk("2026-03-14 09:00:00", "DISCONNECT", "alice", "1.1.1.1", bytes_sent=10 * 1024 * 1024)
    assert detect_large_transfers([evt], threshold_mb=500) == []


def test_off_hours_detected():
    evt = _mk("2026-03-14 02:30:00", "CONNECT", "alice", "1.1.1.1")
    alerts = detect_off_hours([evt], quiet_start_hour=22, quiet_end_hour=6)
    assert len(alerts) == 1


def test_off_hours_not_flagged_during_day():
    evt = _mk("2026-03-14 14:30:00", "CONNECT", "alice", "1.1.1.1")
    assert detect_off_hours([evt], quiet_start_hour=22, quiet_end_hour=6) == []


if __name__ == "__main__":
    import traceback
    tests = [v for k, v in list(globals().items()) if k.startswith("test_")]
    passed = 0
    for t in tests:
        try:
            t()
            passed += 1
        except AssertionError:
            print(f"FAILED: {t.__name__}")
            traceback.print_exc()
    print(f"\n{passed}/{len(tests)} passed")
