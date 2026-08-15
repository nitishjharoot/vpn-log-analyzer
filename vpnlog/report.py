"""Self-contained HTML report — same 'no CDN dependency' philosophy as
my other log-analysis tools: a report that breaks without internet
access defeats the point of a report."""

from collections import Counter
from datetime import datetime

TEMPLATE = """<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>VPN Log Analysis Report</title>
<style>
  body {{ font-family: -apple-system, Segoe UI, sans-serif; background: #0f1115; color: #e6e6e6; margin: 0; padding: 32px; }}
  h1 {{ font-size: 22px; margin-bottom: 4px; }}
  .subtitle {{ color: #8a8f98; font-size: 13px; margin-bottom: 28px; }}
  .stats {{ display: flex; gap: 16px; margin-bottom: 32px; flex-wrap: wrap; }}
  .stat-card {{ background: #1a1d24; border: 1px solid #2a2e37; border-radius: 8px; padding: 16px 20px; min-width: 140px; }}
  .stat-card .num {{ font-size: 28px; font-weight: 600; }}
  .stat-card .label {{ font-size: 12px; color: #8a8f98; text-transform: uppercase; letter-spacing: 0.04em; }}
  .high .num {{ color: #ff5c5c; }}
  .medium .num {{ color: #ffb020; }}
  section {{ margin-bottom: 32px; }}
  h2 {{ font-size: 16px; border-bottom: 1px solid #2a2e37; padding-bottom: 8px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #22252c; }}
  th {{ color: #8a8f98; font-weight: 500; text-transform: uppercase; font-size: 11px; }}
  .sev-high {{ color: #ff5c5c; font-weight: 600; }}
  .sev-medium {{ color: #ffb020; font-weight: 600; }}
  .sev-low {{ color: #6ea8fe; font-weight: 600; }}
  .empty {{ color: #8a8f98; font-style: italic; padding: 12px 0; }}
</style>
</head>
<body>
  <h1>VPN Log Analysis Report</h1>
  <div class="subtitle">Generated {generated_at} &nbsp;|&nbsp; {event_count} events parsed &nbsp;|&nbsp; {alert_count} alerts raised</div>

  <div class="stats">
    <div class="stat-card high"><div class="num">{high_count}</div><div class="label">High severity</div></div>
    <div class="stat-card medium"><div class="num">{medium_count}</div><div class="label">Medium severity</div></div>
    <div class="stat-card"><div class="num">{connect_count}</div><div class="label">Connections</div></div>
    <div class="stat-card"><div class="num">{unique_users}</div><div class="label">Unique users</div></div>
  </div>

  <section>
    <h2>Alerts</h2>
    {alerts_table}
  </section>
</body>
</html>
"""


def _alerts_table(alerts):
    if not alerts:
        return '<div class="empty">No alerts triggered — clean window.</div>'
    rows = "\n".join(
        f'<tr><td class="sev-{a.severity}">{a.severity.upper()}</td>'
        f'<td>{a.rule}</td><td>{a.username}</td><td>{a.detail}</td></tr>'
        for a in alerts
    )
    return f"""<table>
      <tr><th>Severity</th><th>Rule</th><th>User</th><th>Detail</th></tr>
      {rows}
    </table>"""


def generate_report(events, alerts, output_path: str):
    connect_count = sum(1 for e in events if e.event == "CONNECT")
    unique_users = len({e.username for e in events})
    high_count = sum(1 for a in alerts if a.severity == "high")
    medium_count = sum(1 for a in alerts if a.severity == "medium")

    html = TEMPLATE.format(
        generated_at=datetime.now().strftime("%Y-%m-%d %H:%M"),
        event_count=len(events),
        alert_count=len(alerts),
        high_count=high_count,
        medium_count=medium_count,
        connect_count=connect_count,
        unique_users=unique_users,
        alerts_table=_alerts_table(alerts),
    )

    with open(output_path, "w") as f:
        f.write(html)
