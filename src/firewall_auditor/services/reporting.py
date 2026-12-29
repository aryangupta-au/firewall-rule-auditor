"""Compliance-style audit reports in JSON and self-contained HTML.

All values in the HTML report are escaped. Reports state plainly that the
data is synthetic sample data and that scoring is a simplified model.
"""

from __future__ import annotations

import html
import json

DISCLAIMER = (
    "Synthetic sample data for portfolio demonstration. Risk scores use a "
    "simplified, transparent model and are not a vendor rating. Compliance "
    "mapping is illustrative only and is not an audit or certification."
)


def render_json(data: dict) -> str:
    return json.dumps(data, indent=2, sort_keys=False)


def _esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def render_html(data: dict) -> str:
    summary = data["summary"]
    findings = data["findings"]
    plan = data["remediation_plan"]
    compliance_rows = data["compliance"]["rows"]
    severity_rows = "".join(
        f"<tr><td>{_esc(sev)}</td><td>{_esc(count)}</td></tr>"
        for sev, count in summary["by_severity"].items()
    )
    finding_rows = "".join(
        "<tr>"
        f"<td>{_esc(f['risk_score'])}</td>"
        f"<td>{_esc(f['severity'])}</td>"
        f"<td>{_esc(f['category'])}</td>"
        f"<td>{_esc(f['rule_name'] or '(rule set)')}</td>"
        f"<td>{_esc(f['title'])}</td>"
        f"<td>{_esc(f['recommendation'])}</td>"
        "</tr>"
        for f in findings
    ) or '<tr><td colspan="6">No findings.</td></tr>'
    plan_rows = "".join(
        "<tr>"
        f"<td>{_esc(item['priority'])}</td>"
        f"<td>{_esc(item['action'])}</td>"
        f"<td>{_esc(item['rule_name'] or '(rule set)')}</td>"
        f"<td>{_esc(item['severity'])}</td>"
        f"<td>{_esc(item['effort'])}</td>"
        f"<td>{_esc(item['due_within_days'])} days</td>"
        "</tr>"
        for item in plan
    ) or '<tr><td colspan="6">No actions required.</td></tr>'
    compliance_html = "".join(
        "<tr>"
        f"<td>{_esc(row['category'])}</td>"
        f"<td>{_esc(row['finding_count'])}</td>"
        f"<td>{_esc(row['theme'])}</td>"
        f"<td>{_esc(', '.join(row['essential_eight']) or '-')}</td>"
        f"<td>{_esc(', '.join(row['nist_csf']) or '-')}</td>"
        "</tr>"
        for row in compliance_rows
    ) or '<tr><td colspan="5">No findings to map.</td></tr>'
    return f"""<!DOCTYPE html>
<html lang="en-AU">
<head>
<meta charset="utf-8">
<title>Firewall Rule Audit Report</title>
<style>
body {{ font-family: system-ui, sans-serif; margin: 2rem; color: #16202e; }}
table {{ border-collapse: collapse; width: 100%; margin: 1rem 0 2rem; }}
th, td {{ border: 1px solid #cbd5e1; padding: 0.45rem 0.6rem; text-align: left;
  font-size: 0.9rem; vertical-align: top; }}
th {{ background: #0f2a43; color: #ffffff; }}
.note {{ background: #fff7e6; border: 1px solid #e5c07b; padding: 0.8rem 1rem; }}
</style>
</head>
<body>
<h1>Firewall Rule Audit Report</h1>
<p>Generated: {_esc(data['generated_at'])} &middot; Rules audited:
{_esc(data['rule_count'])} &middot; Posture score:
<strong>{_esc(summary['posture_score'])}/100
(grade {_esc(summary['posture_grade'])})</strong></p>
<p class="note">{_esc(DISCLAIMER)}</p>
<h2>Findings by severity</h2>
<table><tr><th>Severity</th><th>Count</th></tr>{severity_rows}</table>
<h2>Prioritised findings</h2>
<table>
<tr><th>Risk</th><th>Severity</th><th>Category</th><th>Rule</th>
<th>Finding</th><th>Recommendation</th></tr>
{finding_rows}
</table>
<h2>Remediation plan</h2>
<table>
<tr><th>#</th><th>Action</th><th>Rule</th><th>Severity</th><th>Effort</th>
<th>Due within</th></tr>
{plan_rows}
</table>
<h2>Illustrative compliance mapping</h2>
<p>{_esc(data['compliance']['disclaimer'])}</p>
<table>
<tr><th>Category</th><th>Findings</th><th>Theme</th>
<th>ACSC Essential Eight</th><th>NIST CSF 2.0</th></tr>
{compliance_html}
</table>
</body>
</html>
"""
