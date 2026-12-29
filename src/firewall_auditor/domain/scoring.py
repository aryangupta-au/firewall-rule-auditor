"""Risk scoring and posture grading.

Scores are a transparent, simplified model for prioritisation practice:
a base value per severity plus small exposure modifiers, capped at 100.
They are not a vendor risk rating and should not be quoted as one.
"""

from __future__ import annotations

from collections import Counter

from firewall_auditor.domain.models import Finding, Severity

SEVERITY_BASE: dict[Severity, int] = {
    Severity.CRITICAL: 90,
    Severity.HIGH: 70,
    Severity.MEDIUM: 45,
    Severity.LOW: 20,
    Severity.INFO: 5,
}

# How much each finding drags the overall posture score down from 100.
POSTURE_WEIGHT: dict[Severity, int] = {
    Severity.CRITICAL: 15,
    Severity.HIGH: 8,
    Severity.MEDIUM: 3,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


def risk_score(severity: Severity, *modifiers: int) -> int:
    """Severity base plus modifiers, clamped to 0-100."""
    return max(0, min(100, SEVERITY_BASE[severity] + sum(modifiers)))


def exposure_modifier(exposure: str) -> int:
    """Extra risk when the exposed side faces untrusted networks."""
    return {"any": 8, "mixed": 6, "public": 4, "private": 0}.get(exposure, 0)


def prioritise(findings: list[Finding]) -> list[Finding]:
    """Highest risk first; ties broken by severity, category and rule name."""
    return sorted(
        findings,
        key=lambda f: (-f.risk_score, f.severity.rank, f.category, f.rule_name),
    )


def posture_score(findings: list[Finding]) -> int:
    """0-100 posture score: 100 minus weighted findings, floored at 0."""
    penalty = sum(POSTURE_WEIGHT[f.severity] for f in findings)
    return max(0, 100 - penalty)


def posture_grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def summarise(findings: list[Finding]) -> dict:
    """Counts by severity and category, plus posture score and grade."""
    by_severity = Counter(f.severity.value for f in findings)
    by_category = Counter(f.category for f in findings)
    score = posture_score(findings)
    return {
        "total_findings": len(findings),
        "by_severity": {sev.value: by_severity.get(sev.value, 0) for sev in Severity},
        "by_category": dict(sorted(by_category.items())),
        "posture_score": score,
        "posture_grade": posture_grade(score),
        "highest_risk_score": max((f.risk_score for f in findings), default=0),
    }
