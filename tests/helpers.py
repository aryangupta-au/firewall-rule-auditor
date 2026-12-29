"""Shared test factories."""

from __future__ import annotations

from datetime import date, timedelta

from firewall_auditor.domain.models import FirewallRule

TODAY = date(2026, 12, 26)


def make_rule(**overrides) -> FirewallRule:
    """A clean, well-owned internal rule; override fields per test."""
    data = dict(
        name="Test rule",
        position=10,
        direction="inbound",
        action="allow",
        protocol="tcp",
        source_cidr="10.0.4.20/32",
        dest_cidr="10.0.4.10/32",
        port_start=443,
        port_end=443,
        logging=True,
        enabled=True,
        owner="App team",
        justification="Application access",
        expiry_date=TODAY + timedelta(days=180),
        hit_count=100,
        last_hit_days_ago=0,
    )
    data.update(overrides)
    return FirewallRule(**data)


def categories(findings) -> list[str]:
    return [finding.category for finding in findings]
