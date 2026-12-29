"""Audit engine: single-rule checks plus rule-set (pairwise) analysis.

Pairwise analysis models first-match firewall semantics: rules are evaluated
in position order and the first matching rule wins. An earlier rule that
fully covers a later rule makes the later rule unreachable — *shadowed* when
the actions differ (a security or availability problem) and *redundant* when
they are the same. Partial overlaps with different actions are *conflicting*
because the effective policy depends on ordering in a way that is easy to
misread. Note that CIDR blocks only nest or are disjoint, so genuine partial
overlap usually comes from port ranges or a source/destination mix.
"""

from __future__ import annotations

from collections import Counter
from datetime import date

from firewall_auditor.analysis import checks
from firewall_auditor.domain import networks, scoring
from firewall_auditor.domain.models import (
    Action,
    Finding,
    FirewallRule,
    Protocol,
    Severity,
)


def _protocol_covers(outer: Protocol, inner: Protocol) -> bool:
    return outer is Protocol.ANY or outer is inner


def _protocols_overlap(a: Protocol, b: Protocol) -> bool:
    return a is Protocol.ANY or b is Protocol.ANY or a is b


def _port_bounds(rule: FirewallRule) -> tuple[int, int]:
    if rule.protocol is Protocol.ICMP or rule.port_start is None:
        return (networks.MIN_PORT, networks.MAX_PORT)
    return (rule.port_start, rule.port_end or rule.port_start)


def rule_covers(outer: FirewallRule, inner: FirewallRule) -> bool:
    """True when every packet matching ``inner`` also matches ``outer``."""
    if outer.direction is not inner.direction:
        return False
    if not _protocol_covers(outer.protocol, inner.protocol):
        return False
    if not networks.network_contains(outer.source_network, inner.source_network):
        return False
    if not networks.network_contains(outer.dest_network, inner.dest_network):
        return False
    outer_ports = _port_bounds(outer)
    inner_ports = _port_bounds(inner)
    return networks.port_range_contains(*outer_ports, *inner_ports)


def rules_overlap(a: FirewallRule, b: FirewallRule) -> bool:
    """True when some packet could match both rules."""
    if a.direction is not b.direction:
        return False
    if not _protocols_overlap(a.protocol, b.protocol):
        return False
    if not networks.networks_overlap(a.source_network, b.source_network):
        return False
    if not networks.networks_overlap(a.dest_network, b.dest_network):
        return False
    a_ports = _port_bounds(a)
    b_ports = _port_bounds(b)
    return networks.ports_overlap(*a_ports, *b_ports)


def _pairwise_findings(rules: list[FirewallRule]) -> list[Finding]:
    ordered = sorted(
        (rule for rule in rules if rule.enabled),
        key=lambda rule: (rule.position, rule.id or 0),
    )
    findings: list[Finding] = []
    for index, earlier in enumerate(ordered):
        for later in ordered[index + 1 :]:
            if earlier.direction is not later.direction:
                continue
            if rule_covers(earlier, later):
                if earlier.action is later.action:
                    findings.append(
                        Finding(
                            category="redundant_rule",
                            severity=Severity.LOW,
                            title="Redundant rule is fully covered by an earlier rule",
                            detail=(
                                f"Rule at position {later.position} can never match: "
                                f"earlier rule {earlier.name!r} (position "
                                f"{earlier.position}) already {earlier.action.value}s "
                                "the same traffic."
                            ),
                            recommendation="Remove the redundant rule to keep the rule set readable.",
                            risk_score=scoring.risk_score(Severity.LOW),
                            rule_id=later.id,
                            rule_name=later.name,
                            related_rule_id=earlier.id,
                            related_rule_name=earlier.name,
                        )
                    )
                else:
                    # Earlier allow hiding a later deny is the dangerous case:
                    # traffic the operator thinks is blocked is actually allowed.
                    dangerous = (
                        earlier.action is Action.ALLOW and later.action is Action.DENY
                    )
                    severity = Severity.CRITICAL if dangerous else Severity.MEDIUM
                    findings.append(
                        Finding(
                            category="shadowed_rule",
                            severity=severity,
                            title="Rule is shadowed by an earlier rule and never matches",
                            detail=(
                                f"Rule at position {later.position} "
                                f"({later.action.value}) is fully covered by earlier "
                                f"rule {earlier.name!r} (position {earlier.position}, "
                                f"{earlier.action.value}). Under first-match semantics "
                                "the later rule is unreachable."
                            ),
                            recommendation=(
                                "Reorder the rules so the specific rule is evaluated "
                                "first, or remove the rule that is no longer intended."
                            ),
                            risk_score=scoring.risk_score(
                                severity, 5 if dangerous else 0
                            ),
                            rule_id=later.id,
                            rule_name=later.name,
                            related_rule_id=earlier.id,
                            related_rule_name=earlier.name,
                        )
                    )
            elif (
                earlier.action is not later.action
                and rules_overlap(earlier, later)
                and not rule_covers(later, earlier)
            ):
                # A narrow earlier exception in front of a broad later rule
                # (later covers earlier) is normal design, not a conflict.
                findings.append(
                    Finding(
                        category="conflicting_rules",
                        severity=Severity.MEDIUM,
                        title="Rules partially overlap with different actions",
                        detail=(
                            f"Rules {earlier.name!r} (position {earlier.position}, "
                            f"{earlier.action.value}) and {later.name!r} (position "
                            f"{later.position}, {later.action.value}) overlap on "
                            "some traffic but neither contains the other, so the "
                            "effective policy depends on ordering."
                        ),
                        recommendation=(
                            "Split or narrow the ranges so each traffic flow has one "
                            "clear intended rule."
                        ),
                        risk_score=scoring.risk_score(Severity.MEDIUM),
                        rule_id=later.id,
                        rule_name=later.name,
                        related_rule_id=earlier.id,
                        related_rule_name=earlier.name,
                    )
                )
    return findings


def _ruleset_findings(rules: list[FirewallRule]) -> list[Finding]:
    findings: list[Finding] = []
    enabled = [rule for rule in rules if rule.enabled]
    has_deny_all = any(
        rule.action is Action.DENY
        and networks.is_any_network(rule.source_network)
        and networks.is_any_network(rule.dest_network)
        for rule in enabled
    )
    if enabled and not has_deny_all:
        findings.append(
            Finding(
                category="missing_deny_all",
                severity=Severity.HIGH,
                title="No explicit deny-all rule",
                detail=(
                    "The rule set has no enabled deny rule covering any source "
                    "to any destination. Default behaviour then depends on the "
                    "platform, and unmatched traffic may not be logged."
                ),
                recommendation=(
                    "Add a final logged deny-all rule in each direction so the "
                    "default posture is explicit."
                ),
                risk_score=scoring.risk_score(Severity.HIGH),
            )
        )
    name_counts = Counter(rule.name.lower() for rule in rules)
    for name, count in sorted(name_counts.items()):
        if count > 1:
            findings.append(
                Finding(
                    category="duplicate_rule_name",
                    severity=Severity.LOW,
                    title="Duplicate rule name",
                    detail=f"{count} rules share the name {name!r}, which makes "
                    "logs and change requests ambiguous.",
                    recommendation="Rename rules so each name is unique and descriptive.",
                    risk_score=scoring.risk_score(Severity.LOW),
                    rule_name=name,
                )
            )
    return findings


def analyse_rules(rules: list[FirewallRule], today: date | None = None) -> list[Finding]:
    """Run the full audit and return findings in priority order.

    Finding IDs are assigned sequentially after prioritisation so in-memory
    results are deterministic; persisted findings get database IDs instead.
    """
    audit_date = today or date.today()
    findings: list[Finding] = []
    for rule in rules:
        findings.extend(checks.check_rule(rule, audit_date))
    findings.extend(_pairwise_findings(rules))
    findings.extend(_ruleset_findings(rules))
    ordered = scoring.prioritise(findings)
    for index, finding in enumerate(ordered, start=1):
        if finding.id is None:
            finding.id = index
    return ordered
