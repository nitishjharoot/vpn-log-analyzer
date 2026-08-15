import argparse
import sys

from vpnlog.parser import parse_file
from vpnlog.detectors import run_all_detectors
from vpnlog.report import generate_report


def main():
    ap = argparse.ArgumentParser(prog="vpnlog", description="VPN log anomaly analyzer.")
    ap.add_argument("logfile")
    ap.add_argument("-o", "--output", default="vpn_report.html")
    args = ap.parse_args()

    try:
        events = parse_file(args.logfile)
    except FileNotFoundError:
        print(f"error: no such file '{args.logfile}'", file=sys.stderr)
        sys.exit(1)

    print(f"parsed {len(events)} events from {args.logfile}")
    if not events:
        print("nothing to analyze — check the log format matches what this tool expects (see README)")
        sys.exit(0)

    alerts = run_all_detectors(events)
    print(f"detected {len(alerts)} alert(s)")
    for a in alerts:
        print(f"  [{a.severity.upper()}] {a.rule} — {a.username} — {a.detail}")

    generate_report(events, alerts, args.output)
    print(f"\nreport written to {args.output}")


if __name__ == "__main__":
    main()
