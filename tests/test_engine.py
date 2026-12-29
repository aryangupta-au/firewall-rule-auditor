import unittest

from firewall_auditor.analysis import engine
from firewall_auditor.domain.models import Severity
from tests.helpers import TODAY, categories, make_rule


def deny_all(position=1000, direction="inbound"):
    return make_rule(
        name=f"Deny all {direction}", position=position, direction=direction,
        action="deny", protocol="any", source_cidr="any", dest_cidr="any",
        port_start=None, port_end=None,
    )


class CoverageTests(unittest.TestCase):
    def test_rule_covers_narrower_rule(self):
        outer = make_rule(source_cidr="any", dest_cidr="10.0.1.10/32",
                          port_start=80, port_end=80)
        inner = make_rule(name="inner", source_cidr="192.0.2.66/32",
                          dest_cidr="10.0.1.10/32", port_start=80, port_end=80)
        self.assertTrue(engine.rule_covers(outer, inner))
        self.assertFalse(engine.rule_covers(inner, outer))

    def test_direction_must_match(self):
        inbound = make_rule(direction="inbound", source_cidr="any", dest_cidr="any")
        outbound = make_rule(name="out", direction="outbound")
        self.assertFalse(engine.rule_covers(inbound, outbound))
        self.assertFalse(engine.rules_overlap(inbound, outbound))

    def test_any_protocol_covers_tcp_but_not_reverse(self):
        any_proto = make_rule(protocol="any", port_start=None, port_end=None)
        tcp = make_rule(name="tcp")
        self.assertTrue(engine.rule_covers(any_proto, tcp))
        self.assertFalse(engine.rule_covers(tcp, any_proto))

    def test_port_range_partial_overlap(self):
        a = make_rule(port_start=8000, port_end=8100)
        b = make_rule(name="b", port_start=8050, port_end=8200)
        self.assertTrue(engine.rules_overlap(a, b))
        self.assertFalse(engine.rule_covers(a, b))
        self.assertFalse(engine.rule_covers(b, a))


class PairwiseTests(unittest.TestCase):
    def test_shadowed_deny_is_critical(self):
        allow_http = make_rule(name="Allow HTTP", position=10, source_cidr="any",
                               dest_cidr="10.0.1.10/32", port_start=80, port_end=80)
        deny_scanner = make_rule(name="Deny scanner", position=20, action="deny",
                                 source_cidr="192.0.2.66/32", dest_cidr="10.0.1.10/32",
                                 port_start=80, port_end=80)
        findings = engine.analyse_rules([allow_http, deny_scanner, deny_all()], today=TODAY)
        shadowed = [f for f in findings if f.category == "shadowed_rule"]
        self.assertEqual(len(shadowed), 1)
        self.assertEqual(shadowed[0].severity, Severity.CRITICAL)
        self.assertEqual(shadowed[0].rule_name, "Deny scanner")
        self.assertEqual(shadowed[0].related_rule_name, "Allow HTTP")

    def test_shadowed_allow_behind_deny_is_medium(self):
        deny_first = make_rule(name="Deny broad", position=10, action="deny",
                               source_cidr="any", dest_cidr="10.0.1.10/32",
                               port_start=80, port_end=80)
        allow_later = make_rule(name="Allow specific", position=20,
                                source_cidr="192.0.2.66/32", dest_cidr="10.0.1.10/32",
                                port_start=80, port_end=80)
        findings = engine.analyse_rules([deny_first, allow_later, deny_all()], today=TODAY)
        shadowed = [f for f in findings if f.category == "shadowed_rule"]
        self.assertEqual(len(shadowed), 1)
        self.assertEqual(shadowed[0].severity, Severity.MEDIUM)

    def test_redundant_identical_rules(self):
        first = make_rule(name="DNS one", position=10, protocol="udp",
                          port_start=53, port_end=53)
        second = make_rule(name="DNS two", position=20, protocol="udp",
                           port_start=53, port_end=53)
        findings = engine.analyse_rules([first, second, deny_all()], today=TODAY)
        redundant = [f for f in findings if f.category == "redundant_rule"]
        self.assertEqual(len(redundant), 1)
        self.assertEqual(redundant[0].rule_name, "DNS two")

    def test_conflicting_partial_port_overlap(self):
        allow = make_rule(name="Allow range", position=10,
                          port_start=8000, port_end=8100)
        deny = make_rule(name="Deny range", position=20, action="deny",
                         port_start=8050, port_end=8200)
        findings = engine.analyse_rules([allow, deny, deny_all()], today=TODAY)
        self.assertIn("conflicting_rules", categories(findings))

    def test_narrow_exception_before_broad_rule_is_not_conflict(self):
        deny_bad = make_rule(name="Deny bad host", position=10, action="deny",
                             source_cidr="192.0.2.66/32", dest_cidr="10.0.1.10/32",
                             port_start=443, port_end=443)
        allow_all = make_rule(name="Allow HTTPS", position=20, source_cidr="any",
                              dest_cidr="10.0.1.10/32", port_start=443, port_end=443)
        findings = engine.analyse_rules([deny_bad, allow_all, deny_all()], today=TODAY)
        self.assertNotIn("conflicting_rules", categories(findings))
        self.assertNotIn("shadowed_rule", categories(findings))

    def test_disabled_earlier_rule_does_not_shadow(self):
        disabled_allow = make_rule(name="Disabled allow", position=10, enabled=False,
                                   source_cidr="any", dest_cidr="10.0.1.10/32",
                                   port_start=80, port_end=80)
        deny_scanner = make_rule(name="Deny scanner", position=20, action="deny",
                                 source_cidr="192.0.2.66/32", dest_cidr="10.0.1.10/32",
                                 port_start=80, port_end=80)
        findings = engine.analyse_rules(
            [disabled_allow, deny_scanner, deny_all()], today=TODAY
        )
        self.assertNotIn("shadowed_rule", categories(findings))


class RulesetTests(unittest.TestCase):
    def test_missing_deny_all(self):
        findings = engine.analyse_rules([make_rule()], today=TODAY)
        self.assertIn("missing_deny_all", categories(findings))

    def test_deny_all_present_no_finding(self):
        findings = engine.analyse_rules([make_rule(), deny_all()], today=TODAY)
        self.assertNotIn("missing_deny_all", categories(findings))

    def test_duplicate_rule_names(self):
        findings = engine.analyse_rules(
            [make_rule(name="Same"), make_rule(name="same", position=20), deny_all()],
            today=TODAY,
        )
        self.assertIn("duplicate_rule_name", categories(findings))

    def test_findings_prioritised_by_risk(self):
        risky = make_rule(name="Risky", position=10, source_cidr="any",
                          dest_cidr="any", protocol="any",
                          port_start=None, port_end=None, logging=False, owner="")
        findings = engine.analyse_rules([risky, deny_all()], today=TODAY)
        scores = [f.risk_score for f in findings]
        self.assertEqual(scores, sorted(scores, reverse=True))
        self.assertEqual(findings[0].category, "any_any_allow")

    def test_empty_ruleset_has_no_findings(self):
        self.assertEqual(engine.analyse_rules([], today=TODAY), [])


if __name__ == "__main__":
    unittest.main()
