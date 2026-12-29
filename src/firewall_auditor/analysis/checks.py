"""Individual audit checks.

Each check takes a normalised :class:`FirewallRule` (plus ``today`` where
dates matter) and returns a list of findings. Checks are pure functions so
they can be unit-tested with small hand-built rules.
"""

from __future__ import annotations

from datetime import date

from firewall_auditor.domain import networks, ports, scoring
from firewall_auditor.domain.models import Action, Finding, FirewallRule, Protocol, Severity

UNUSED_THRESHOLD_DAYS = 90
EXPIRING_SOON_DAYS = 30


def _finding(
    rule: FirewallRule,
    category: str,
    severity: Severity,
    title: str,
    detail: str,
    recommendation: str,
    *modifiers: int,
) -> Finding:
    return Finding(
        category=category,
        severity=severity,
        title=title,
        detail=detail,
        recommendation=recommendation,
        risk_score=scoring.risk_score(severity, *modifiers),
        rule_id=rule.id,
        rule_name=rule.name,
    )


def check_any_any(rule: FirewallRule) -> list[Finding]:
    """Allow rule from anywhere to anywhere — the classic temporary rule."""
    if not rule.enabled or not rule.is_allow:
        return []
    if not (
        networks.is_any_network(rule.source_network)
        and networks.is_any_network(rule.dest_network)
    ):
        return []
    all_ports = rule.protocol is Protocol.ANY or networks.covers_all_ports(
        rule.port_start, rule.port_end
    )
    severity = Severity.CRITICAL if all_ports else Severity.HIGH
    return [
        _finding(
            rule,
            "any_any_allow",
            severity,
            "Any-to-any allow rule",
            f"Rule allows {rule.protocol.value} traffic from any source to any "
            f"destination on ports {rule.ports_label}. It bypasses network "
            "segmentation for everything behind this firewall.",
            "Remove the rule or narrow it to the specific source, destination "
            "and ports that the business service actually needs.",
            scoring.exposure_modifier("any"),
        )
    ]


def check_any_protocol(rule: FirewallRule) -> list[Finding]:
    if not rule.enabled or not rule.is_allow or rule.protocol is not Protocol.ANY:
        return []
    if networks.is_any_network(rule.source_network) and networks.is_any_network(
        rule.dest_network
    ):
        return []  # already covered by the any-any finding
    severity = (
        Severity.HIGH
        if networks.exposure(rule.source_network) in {"any", "public", "mixed"}
        else Severity.MEDIUM
    )
    return [
        _finding(
            rule,
            "any_protocol",
            severity,
            "Allow rule permits any protocol",
            f"Rule allows every IP protocol from {rule.source_cidr} to "
            f"{rule.dest_cidr}, not just the service it was created for.",
            "Restrict the rule to the single protocol (TCP, UDP or ICMP) the "
            "service uses.",
            scoring.exposure_modifier(networks.exposure(rule.source_network)),
        )
    ]


def check_all_ports(rule: FirewallRule) -> list[Finding]:
    if not rule.enabled or not rule.is_allow or rule.protocol is Protocol.ICMP:
        return []
    if rule.protocol is Protocol.ANY:
        return []  # covered by any-protocol / any-any findings
    if not networks.covers_all_ports(rule.port_start, rule.port_end):
        return []
    if networks.is_any_network(rule.source_network) and networks.is_any_network(
        rule.dest_network
    ):
        return []  # covered by any-any
    source_exposure = networks.exposure(rule.source_network)
    severity = Severity.HIGH if source_exposure in {"any", "public", "mixed"} else Severity.MEDIUM
    return [
        _finding(
            rule,
            "all_ports_open",
            severity,
            "Allow rule opens all ports",
            f"Rule allows {rule.protocol.value} on every port (1-65535) from "
            f"{rule.source_cidr} to {rule.dest_cidr}.",
            "Narrow the rule to the specific destination port(s) of the service.",
            scoring.exposure_modifier(source_exposure),
        )
    ]


def check_broad_source(rule: FirewallRule) -> list[Finding]:
    """Allow rule whose source network is far broader than a service needs."""
    if not rule.enabled or not rule.is_allow:
        return []
    source = rule.source_network
    if networks.is_any_network(source):
        return []  # any-source exposure is covered by the specific checks
    breadth = networks.cidr_breadth(source)
    source_exposure = networks.exposure(source)
    if breadth == "very_broad":
        severity = Severity.HIGH if source_exposure != "private" else Severity.MEDIUM
    elif breadth == "broad" and source_exposure != "private":
        severity = Severity.MEDIUM
    else:
        return []
    return [
        _finding(
            rule,
            "broad_source_cidr",
            severity,
            "Overly broad source network",
            f"Source {rule.source_cidr} covers {networks.address_count(source):,} "
            f"addresses ({source_exposure} space). A service rule rarely needs "
            "a source range this wide.",
            "Narrow the source to the partner range, VPN pool or jump-host "
            "addresses that legitimately use this service.",
            scoring.exposure_modifier(source_exposure),
        )
    ]


def check_dangerous_ports(rule: FirewallRule) -> list[Finding]:
    """Database / file-sharing / cleartext ports reachable from untrusted space."""
    if not rule.enabled or not rule.is_allow or rule.protocol is Protocol.ICMP:
        return []
    assert rule.port_start is not None and rule.port_end is not None
    source_exposure = networks.exposure(rule.source_network)
    if source_exposure == "private":
        return []  # internal-only exposure is normal for these services
    found = ports.dangerous_ports_in_range(rule.port_start, rule.port_end)
    if not found:
        return []
    severity = Severity.CRITICAL if source_exposure == "any" else Severity.HIGH
    listing = "; ".join(
        f"{port}/{service} ({reason})" for port, service, reason in found
    )
    return [
        _finding(
            rule,
            "dangerous_port_exposed",
            severity,
            "Sensitive service port exposed to untrusted network",
            f"Rule exposes {listing} from {rule.source_cidr} ({source_exposure}) "
            f"to {rule.dest_cidr}.",
            "Remove public access. Reach the service over VPN or a jump host, "
            "or restrict the source to named partner addresses.",
            scoring.exposure_modifier(source_exposure),
        )
    ]


def check_management_ports(rule: FirewallRule) -> list[Finding]:
    """SSH/RDP/VNC reachable from outside private space."""
    if not rule.enabled or not rule.is_allow or rule.protocol is Protocol.ICMP:
        return []
    assert rule.port_start is not None and rule.port_end is not None
    source_exposure = networks.exposure(rule.source_network)
    if source_exposure == "private":
        return []
    found = ports.management_ports_in_range(rule.port_start, rule.port_end)
    if not found:
        return []
    if source_exposure == "any":
        severity = Severity.CRITICAL
    elif source_exposure == "mixed":
        severity = Severity.HIGH
    else:
        severity = Severity.MEDIUM
    listing = ", ".join(f"{port}/{service}" for port, service in found)
    return [
        _finding(
            rule,
            "management_port_exposed",
            severity,
            "Remote administration port exposed",
            f"Rule allows {listing} from {rule.source_cidr} ({source_exposure}) "
            f"to {rule.dest_cidr}. Internet-facing administration ports are "
            "scanned and brute-forced continuously.",
            "Remove direct exposure; administer through a VPN or hardened jump "
            "host with multi-factor authentication.",
            scoring.exposure_modifier(source_exposure),
        )
    ]


def check_missing_logging(rule: FirewallRule) -> list[Finding]:
    if not rule.enabled or rule.logging:
        return []
    severity = Severity.MEDIUM if rule.is_allow else Severity.LOW
    return [
        _finding(
            rule,
            "missing_logging",
            severity,
            "Rule does not log matches",
            f"{rule.action.value.capitalize()} rule has logging disabled, so "
            "traffic matching it leaves no record for incident investigation.",
            "Enable logging on the rule and forward logs to central storage.",
        )
    ]


def check_missing_owner(rule: FirewallRule) -> list[Finding]:
    if not rule.enabled or rule.owner:
        return []
    return [
        _finding(
            rule,
            "missing_owner",
            Severity.MEDIUM,
            "Rule has no owner",
            "No team or person is recorded as accountable for this rule, so "
            "nobody can confirm whether it is still needed.",
            "Assign an owning team and record it on the rule.",
        )
    ]


def check_missing_justification(rule: FirewallRule) -> list[Finding]:
    if not rule.enabled or not rule.is_allow or rule.justification:
        return []
    return [
        _finding(
            rule,
            "missing_justification",
            Severity.LOW,
            "Allow rule has no business justification",
            "The rule permits traffic but records no business reason, which "
            "makes recertification guesswork.",
            "Record the business service and ticket reference that justify "
            "this access.",
        )
    ]


def check_expiry(rule: FirewallRule, today: date) -> list[Finding]:
    """Expired, expiring-soon and no-expiry-date lifecycle findings."""
    if not rule.enabled:
        return []
    findings: list[Finding] = []
    days = rule.days_until_expiry(today)
    if days is None:
        if rule.is_allow:
            findings.append(
                _finding(
                    rule,
                    "no_expiry_date",
                    Severity.LOW,
                    "Allow rule has no expiry or review date",
                    "Permanent allow rules accumulate long after the need has "
                    "passed. This rule has no date forcing a review.",
                    "Set a review/expiry date (for example 12 months for "
                    "standing access, sooner for temporary access).",
                )
            )
        return findings
    if days < 0:
        severity = Severity.HIGH if rule.is_allow else Severity.MEDIUM
        findings.append(
            _finding(
                rule,
                "expired_rule",
                severity,
                "Rule is past its expiry date",
                f"Rule expired on {rule.expiry_date} ({abs(days)} days ago) "
                "but is still enabled.",
                "Confirm with the owner, then remove the rule or formally "
                "extend it through a change request.",
            )
        )
    elif days <= EXPIRING_SOON_DAYS:
        findings.append(
            _finding(
                rule,
                "expiring_soon",
                Severity.LOW,
                "Rule expires soon",
                f"Rule expires on {rule.expiry_date} ({days} days from the "
                "audit date).",
                "Confirm with the owner whether access is still required "
                "before the expiry date arrives.",
            )
        )
    return findings


def check_unused(rule: FirewallRule) -> list[Finding]:
    if not rule.enabled:
        return []
    if rule.last_hit_days_ago is None or rule.last_hit_days_ago <= UNUSED_THRESHOLD_DAYS:
        return []
    return [
        _finding(
            rule,
            "unused_rule",
            Severity.MEDIUM,
            "Rule has not matched traffic recently",
            f"Last hit was {rule.last_hit_days_ago} days ago "
            f"(hit count {rule.hit_count}). Unused allow rules are pure "
            "attack surface.",
            "Confirm with the owner and remove the rule if the service no "
            "longer needs it.",
        )
    ]


def check_disabled(rule: FirewallRule) -> list[Finding]:
    if rule.enabled:
        return []
    return [
        _finding(
            rule,
            "disabled_rule",
            Severity.INFO,
            "Disabled rule still in the rule set",
            "Disabled rules create confusion during incidents and can be "
            "re-enabled without review.",
            "Delete the rule, or document why it is kept and review it "
            "regularly.",
        )
    ]


SINGLE_RULE_CHECKS = (
    check_any_any,
    check_any_protocol,
    check_all_ports,
    check_broad_source,
    check_dangerous_ports,
    check_management_ports,
    check_missing_logging,
    check_missing_owner,
    check_missing_justification,
    check_unused,
    check_disabled,
)


def check_rule(rule: FirewallRule, today: date) -> list[Finding]:
    """Run every single-rule check against one rule."""
    findings: list[Finding] = []
    for check in SINGLE_RULE_CHECKS:
        findings.extend(check(rule))
    findings.extend(check_expiry(rule, today))
    return findings
