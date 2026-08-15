# VPN Log Analyzer

![VPN Log Analyzer screenshot](screenshot.png)

Parses VPN connection logs and flags five kinds of anomalies: impossible travel (same user, two very different source IPs too close in time), auth brute-force bursts, abnormally long sessions, unusually large uploads, and off-hours connections. Outputs a self-contained HTML report.

## A note on the log format

This parses a **simplified log format** I designed — timestamp, event type, username, source IP, bytes transferred, session duration — modeled after what real VPN servers log, rather than OpenVPN's exact native log syntax. I made that choice deliberately: the interesting engineering here is the detection logic, not reverse-engineering every real-world VPN log variant. The format is fully documented in `parser.py` and it would be a contained, well-scoped follow-up to add an OpenVPN-native parser alongside this one.

Log line format:
```
{timestamp} {event} user={username} ip={ip} [bytes_sent={n}] [bytes_recv={n}] [duration={seconds}]
```
Events: `CONNECT`, `DISCONNECT`, `AUTH_FAIL`

## The five detectors

| Rule | Severity | What it catches |
|---|---|---|
| `impossible_travel` | High | Same user connects from two different IPs within 10 minutes — the VPN equivalent of the classic "impossible travel" SIEM rule for cloud logins. Doesn't use real geolocation (kept dependency-free); uses IP-change-within-implausible-time as an honest, simpler proxy. |
| `auth_brute_force` | High/Medium | Sliding-window detection — 5+ failed auths from one IP within 5 minutes, same technique as SSH brute-force detection. |
| `large_transfer` | Medium | A session uploading more than 500MB — the direction that matters for exfiltration concerns is *sent* (client → server), not received. |
| `long_session` | Low | A session lasting 12+ hours — could be a forgotten open connection, or worth a second look. |
| `off_hours_connection` | Low | Connections outside typical hours (10pm–6am by default). Not inherently suspicious alone — deliberately kept at low severity — but useful context alongside the higher-confidence rules. |

## Install & run

```bash
# generate a synthetic sample log to try it on
python3 generate_sample_log.py

# analyze it
python3 -m vpnlog.cli sample_logs/vpn.log.sample

# custom output path
python3 -m vpnlog.cli sample_logs/vpn.log.sample -o report.html
```

### Example output

```
parsed 45 events from sample_logs/vpn.log.sample
detected 6 alert(s)
  [HIGH] impossible_travel — nitish.jha — connected from 203.0.113.10 then 198.51.100.77 only 6 min apart — implausible for two genuinely different networks/locations
  [MEDIUM] auth_brute_force — admin, ops.priya, dev.raj — 5 failed auth attempts from 192.0.2.55 in 5min against 3 account(s)
  [MEDIUM] large_transfer — intern.sam — uploaded 600MB in one session from 203.0.113.13 — worth confirming this was expected
  [LOW] long_session — ops.priya — session from 203.0.113.11 lasted 14.0h — worth confirming this was expected
  [LOW] off_hours_connection — intern.sam — connected at 02:00 from 203.0.113.12 — outside typical hours
  [LOW] off_hours_connection — dev.raj — connected at 04:00 from 203.0.113.11 — outside typical hours
```

All 5 detector types fired correctly against the synthetic log, with zero false positives against the normal background traffic mixed in alongside them.

## Tests

```bash
python3 tests/test_vpnlog.py
```

15 tests. Every detector gets tested for both cases — that it correctly fires on the anomaly it's designed to catch, *and* that it correctly stays silent on normal traffic (e.g. same-IP reconnects don't trigger impossible travel; a 5-hour gap between different IPs doesn't either, since that's plausible network switching). Testing only the positive case is an easy trap — a detector that always fires "passes" a test that only checks detection, so I made sure every rule has a negative test too.

## Limitations

- Impossible travel uses "different IP within N minutes" as a proxy for impossible travel, not real geolocation distance — a deliberate dependency-free tradeoff, but it means it can't distinguish "impossible" from merely "fast" travel between genuinely nearby locations.
- No baseline learning — thresholds (500MB, 12 hours, 5 failed attempts) are fixed constants, not learned per-user or per-organization behavior.
- Simplified log format, as noted above.

---

## Explaining this project in an interview

**"Walk me through it."**
It parses VPN connection logs and runs five independent anomaly detectors — impossible travel, auth brute force, long sessions, large transfers, and off-hours connections — each a separately testable function, aggregated and severity-ranked into a report.

**"What's 'impossible travel' and how do you detect it without a geolocation service?"**
It's the pattern where the same account connects from two IPs implying different locations faster than physically possible — a classic sign of credential compromise. I deliberately didn't add a geolocation dependency; instead I use "different IP within an implausibly short window" as an honest proxy. It's a real tradeoff — less precise than true geo-distance, but keeps the tool dependency-free and the logic fully explainable.

**"Why is 'large transfer' only checking bytes sent, not received?"**
Because the direction that matters for data exfiltration is the client uploading *out* — bytes received (downloaded) is normal, often large, traffic that isn't a security concern in the same way.

**"How did you make sure your detectors actually work and aren't just always firing?"**
Every detector has both a positive test (does it fire when it should) and a negative test (does it correctly stay silent on normal traffic). That negative-case discipline matters — a rule that fires on everything technically "catches" the anomaly in a demo but is useless and alert-fatiguing in practice.

**"What would you improve for production use?"**
Real IP geolocation for impossible travel (trading dependency-freedom for actual distance/plausible-speed calculation), and baseline learning per user instead of fixed global thresholds — a night-shift employee's normal hours shouldn't trip the same "off hours" rule as everyone else's.

## License

MIT
