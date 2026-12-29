"""Illustrative compliance mapping for finding categories.

Maps each finding category at a high level to ACSC Essential Eight strategies
and NIST CSF 2.0 functions as a learning aid. This is not an audit, an
assessment or a certification, and the mapping is deliberately coarse.
"""

from __future__ import annotations

from collections import Counter

from firewall_auditor.domain.models import Finding

DISCLAIMER = (
    "Illustrative mapping only: finding themes are linked at a high level to "
    "ACSC Essential Eight strategies and NIST CSF 2.0 functions for learning. "
    "This is not a compliance audit or certification."
)

# category -> (theme, essential eight strategies, nist csf functions)
CATEGORY_COMPLIANCE: dict[str, tuple[str, list[str], list[str]]] = {
    "any_any_allow": ("Network segmentation", ["Restrict administrative privileges"], ["PR.AC", "PR.PS"]),
    "any_protocol": ("Network segmentation", ["Restrict administrative privileges"], ["PR.AC"]),
    "all_ports_open": ("Network segmentation", ["Restrict administrative privileges"], ["PR.AC"]),
    "broad_source_cidr": ("Network segmentation", ["Restrict administrative privileges"], ["PR.AC"]),
    "dangerous_port_exposed": ("Attack surface reduction", ["Patch applications", "Patch operating systems"], ["PR.AC", "ID.RA"]),
    "management_port_exposed": ("Administrative access", ["Restrict administrative privileges", "Multi-factor authentication"], ["PR.AC", "PR.AT"]),
    "missing_logging": ("Logging and monitoring", ["Regular backups"], ["DE.CM", "PR.PS"]),
    "missing_owner": ("Governance and accountability", [], ["GV.OC", "GV.RR"]),
    "missing_justification": ("Governance and accountability", [], ["GV.OC", "GV.PO"]),
    "expired_rule": ("Rule lifecycle management", [], ["PR.PS", "ID.AM"]),
    "expiring_soon": ("Rule lifecycle management", [], ["PR.PS", "ID.AM"]),
    "no_expiry_date": ("Rule lifecycle management", [], ["PR.PS", "ID.AM"]),
    "unused_rule": ("Rule lifecycle management", [], ["PR.PS", "ID.AM"]),
    "disabled_rule": ("Rule lifecycle management", [], ["PR.PS"]),
    "shadowed_rule": ("Rule ordering and effectiveness", [], ["PR.AC", "DE.CM"]),
    "redundant_rule": ("Rule hygiene", [], ["PR.PS"]),
    "conflicting_rules": ("Rule ordering and effectiveness", [], ["PR.AC"]),
    "missing_deny_all": ("Default-deny posture", ["Restrict administrative privileges"], ["PR.AC"]),
    "duplicate_rule_name": ("Rule hygiene", [], ["ID.AM"]),
}


def compliance_summary(findings: list[Finding]) -> dict:
    """Group findings by compliance theme with framework references."""
    counts = Counter(f.category for f in findings)
    rows = []
    for category, count in sorted(counts.items()):
        theme, essential_eight, nist = CATEGORY_COMPLIANCE.get(
            category, ("Unmapped", [], [])
        )
        rows.append(
            {
                "category": category,
                "finding_count": count,
                "theme": theme,
                "essential_eight": essential_eight,
                "nist_csf": nist,
            }
        )
    return {"disclaimer": DISCLAIMER, "rows": rows}
