"""Prioritised remediation plan built from audit findings."""

from __future__ import annotations

from firewall_auditor.domain.models import Finding, Severity

# category -> (remediation action, rough effort for planning)
REMEDIATION_ACTIONS: dict[str, tuple[str, str]] = {
    "any_any_allow": ("Remove or narrow the any-to-any rule", "medium"),
    "any_protocol": ("Restrict the rule to a single protocol", "small"),
    "all_ports_open": ("Narrow the rule to the service port(s)", "small"),
    "broad_source_cidr": ("Narrow the source network to named ranges", "medium"),
    "dangerous_port_exposed": ("Remove untrusted access to the sensitive service", "medium"),
    "management_port_exposed": ("Move administration behind VPN / jump host", "medium"),
    "missing_logging": ("Enable logging and central log forwarding", "small"),
    "missing_owner": ("Assign an accountable owning team", "small"),
    "missing_justification": ("Record the business justification and ticket", "small"),
    "expired_rule": ("Remove the expired rule or formally extend it", "small"),
    "expiring_soon": ("Confirm continued need before expiry", "small"),
    "no_expiry_date": ("Set a review/expiry date", "small"),
    "unused_rule": ("Confirm with owner and remove the unused rule", "small"),
    "disabled_rule": ("Delete or document the disabled rule", "small"),
    "shadowed_rule": ("Reorder rules so the intended rule matches first", "medium"),
    "redundant_rule": ("Remove the redundant rule", "small"),
    "conflicting_rules": ("Split overlapping ranges into clear rules", "medium"),
    "missing_deny_all": ("Add a final logged deny-all rule", "small"),
    "duplicate_rule_name": ("Rename rules to unique descriptive names", "small"),
}

# Suggested remediation windows by severity (days), for planning only.
DUE_DAYS: dict[Severity, int] = {
    Severity.CRITICAL: 7,
    Severity.HIGH: 30,
    Severity.MEDIUM: 90,
    Severity.LOW: 180,
    Severity.INFO: 365,
}


def build_remediation_plan(findings: list[Finding]) -> list[dict]:
    """One prioritised action per finding, highest risk first."""
    plan = []
    for priority, finding in enumerate(findings, start=1):
        action, effort = REMEDIATION_ACTIONS.get(
            finding.category, ("Review and remediate the finding", "medium")
        )
        plan.append(
            {
                "priority": priority,
                "finding_id": finding.id,
                "rule_id": finding.rule_id,
                "rule_name": finding.rule_name,
                "category": finding.category,
                "severity": finding.severity.value,
                "risk_score": finding.risk_score,
                "action": action,
                "recommendation": finding.recommendation,
                "effort": effort,
                "due_within_days": DUE_DAYS[finding.severity],
            }
        )
    return plan


def remediation_summary(plan: list[dict]) -> dict:
    """Counts by severity and effort for the plan header."""
    by_severity: dict[str, int] = {}
    by_effort: dict[str, int] = {}
    for item in plan:
        by_severity[item["severity"]] = by_severity.get(item["severity"], 0) + 1
        by_effort[item["effort"]] = by_effort.get(item["effort"], 0) + 1
    return {"total_actions": len(plan), "by_severity": by_severity, "by_effort": by_effort}
