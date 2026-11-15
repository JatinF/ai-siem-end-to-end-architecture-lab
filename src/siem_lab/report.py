"""Static analyst report. A React build was not run."""

from __future__ import annotations

from html import escape

from siem_lab.lab import Lab


def render(lab: Lab, measured: dict[str, object]) -> str:
    findings = list(lab.cases.findings.values())[:12]
    incidents = list(lab.cases.incidents.values())
    finding_rows = "\n".join(
        "<tr>"
        f"<td>{escape(item.finding_id)}</td>"
        f"<td>{escape(item.rule_id or '')}</td>"
        f"<td>{escape(', '.join(item.evidence_event_ids))}</td>"
        f"<td>{escape(item.summary)}</td>"
        "</tr>"
        for item in findings
    )
    incident_rows = "\n".join(
        "<tr>"
        f"<td>{escape(item.incident_id)}</td>"
        f"<td>{escape(item.status)}</td>"
        f"<td>{escape(item.assignee or '')}</td>"
        f"<td>{escape(', '.join(item.evidence_event_ids))}</td>"
        f"<td>{escape('; '.join(note['text'] for note in item.notes))}</td>"
        "</tr>"
        for item in incidents
    )
    notice = escape(str(measured.get("notice", "")))
    detector = escape(str(measured.get("served_detector", "")))
    saturation = escape(str(measured.get("saturation", "")))
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Simulated SIEM analyst report</title>
  <style>
    body {{ font-family: Segoe UI, sans-serif; margin: 2rem; color: #1a1c1f; }}
    h1 {{ font-size: 1.4rem; }}
    .banner {{ background: #fff4d6; border: 1px solid #e0c36a; padding: 0.8rem; }}
    table {{ border-collapse: collapse; width: 100%; margin: 1rem 0 2rem; }}
    th, td {{
      border: 1px solid #d5d8dd;
      padding: 0.4rem 0.5rem;
      text-align: left;
      vertical-align: top;
    }}
    th {{ background: #f4f6f8; }}
  </style>
</head>
<body>
  <h1>Simulated SIEM analyst report</h1>
  <p class="banner">{notice} Deployment is NO-GO. This page is a static file.
  React was not built. OpenSearch, Kafka, and Flink were not started.</p>
  <h2>Measured comparison</h2>
  <p>Served detector: {detector}</p>
  <p>{saturation}</p>
  <h2>Findings</h2>
  <table>
    <thead><tr><th>Finding</th><th>Rule</th><th>Evidence</th><th>Summary</th></tr></thead>
    <tbody>
      {finding_rows}
    </tbody>
  </table>
  <h2>Incidents</h2>
  <table>
    <thead><tr><th>Incident</th><th>Status</th><th>Assignee</th><th>Evidence</th><th>Notes</th></tr></thead>
    <tbody>
      {incident_rows}
    </tbody>
  </table>
</body>
</html>
"""
