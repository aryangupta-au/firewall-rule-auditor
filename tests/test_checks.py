import unittest
from datetime import timedelta

from firewall_auditor.analysis import checks
from firewall_auditor.domain.models import Severity
from tests.helpers import TODAY, categories, make_rule


class AnyAnyTests(unittest.TestCase):
    def test_any_any_all_ports_is_critical(self):
        rule = make_rule(source_cidr="any", dest_cidr="any", protocol="any",
                         port_start=None, port_end=None)
        findings = checks.check_any_any(rule)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, Severity.CRITICAL)
        self.assertGreaterEqual(findings[0].risk_score, 90)

    def test_any_any_single_port_is_high(self):
        rule = make_rule(source_cidr="any", dest_cidr="any")
        findings = checks.check_any_any(rule)
        self.assertEqual(findings[0].severity, Severity.HIGH)

    def test_public_https_rule_is_not_any_any(self):
        rule = make_rule(source_cidr="any", dest_cidr="10.0.1.10/32")
        self.assertEqual(checks.check_any_any(rule), [])

    def test_deny_any_any_is_not_flagged(self):
        rule = make_rule(action="deny", source_cidr="any", dest_cidr="any",
                         protocol="any", port_start=None, port_end=None)
        self.assertEqual(checks.check_any_any(rule), [])

    def test_disabled_rule_is_not_flagged(self):
        rule = make_rule(enabled=False, source_cidr="any", dest_cidr="any")
        self.assertEqual(checks.check_any_any(rule), [])


class ExposureCheckTests(unittest.TestCase):
    def test_any_protocol_from_public_is_high(self):
        rule = make_rule(protocol="any", source_cidr="203.0.113.0/24",
                         port_start=None, port_end=None)
        findings = checks.check_any_protocol(rule)
        self.assertEqual(findings[0].severity, Severity.HIGH)

    def test_all_ports_from_any_source_is_high(self):
        rule = make_rule(source_cidr="any", port_start=1, port_end=65535)
        self.assertEqual(checks.check_all_ports(rule)[0].severity, Severity.HIGH)

    def test_all_ports_internal_is_medium(self):
        rule = make_rule(port_start=1, port_end=65535)
        self.assertEqual(checks.check_all_ports(rule)[0].severity, Severity.MEDIUM)

    def test_broad_public_source(self):
        rule = make_rule(source_cidr="45.0.0.0/8")
        findings = checks.check_broad_source(rule)
        self.assertEqual(findings[0].category, "broad_source_cidr")
        self.assertEqual(findings[0].severity, Severity.HIGH)

    def test_broad_private_source_is_medium(self):
        rule = make_rule(source_cidr="10.0.0.0/8")
        self.assertEqual(checks.check_broad_source(rule)[0].severity, Severity.MEDIUM)

    def test_narrow_source_not_broad(self):
        self.assertEqual(checks.check_broad_source(make_rule()), [])
        rule = make_rule(source_cidr="203.0.113.0/24")
        self.assertEqual(checks.check_broad_source(rule), [])


class DangerousPortTests(unittest.TestCase):
    def test_smb_from_any_is_critical(self):
        rule = make_rule(source_cidr="any", port_start=445, port_end=445)
        findings = checks.check_dangerous_ports(rule)
        self.assertEqual(findings[0].severity, Severity.CRITICAL)
        self.assertIn("SMB", findings[0].detail)

    def test_mysql_from_public_range_is_high(self):
        rule = make_rule(source_cidr="198.51.100.0/24", port_start=3306, port_end=3306)
        self.assertEqual(checks.check_dangerous_ports(rule)[0].severity, Severity.HIGH)

    def test_database_internal_only_not_flagged(self):
        rule = make_rule(port_start=5432, port_end=5432)  # private source
        self.assertEqual(checks.check_dangerous_ports(rule), [])

    def test_range_covering_dangerous_port_flagged(self):
        rule = make_rule(source_cidr="203.0.113.5/32", port_start=3300, port_end=3400)
        self.assertEqual(len(checks.check_dangerous_ports(rule)), 1)

    def test_https_not_dangerous(self):
        rule = make_rule(source_cidr="any")
        self.assertEqual(checks.check_dangerous_ports(rule), [])


class ManagementPortTests(unittest.TestCase):
    def test_rdp_from_any_is_critical(self):
        rule = make_rule(source_cidr="any", port_start=3389, port_end=3389)
        findings = checks.check_management_ports(rule)
        self.assertEqual(findings[0].severity, Severity.CRITICAL)
        self.assertIn("RDP", findings[0].detail)

    def test_ssh_from_named_public_host_is_medium(self):
        rule = make_rule(source_cidr="203.0.113.9/32", port_start=22, port_end=22)
        self.assertEqual(checks.check_management_ports(rule)[0].severity, Severity.MEDIUM)

    def test_ssh_internal_not_flagged(self):
        rule = make_rule(port_start=22, port_end=22)
        self.assertEqual(checks.check_management_ports(rule), [])

    def test_management_ports_not_double_reported_as_dangerous(self):
        rule = make_rule(source_cidr="any", port_start=22, port_end=22)
        self.assertEqual(checks.check_dangerous_ports(rule), [])


class GovernanceAndLifecycleTests(unittest.TestCase):
    def test_missing_logging_allow_medium_deny_low(self):
        self.assertEqual(
            checks.check_missing_logging(make_rule(logging=False))[0].severity,
            Severity.MEDIUM,
        )
        self.assertEqual(
            checks.check_missing_logging(make_rule(logging=False, action="deny"))[0].severity,
            Severity.LOW,
        )

    def test_missing_owner_and_justification(self):
        rule = make_rule(owner="", justification="")
        self.assertIn("missing_owner", categories(checks.check_missing_owner(rule)))
        self.assertIn(
            "missing_justification",
            categories(checks.check_missing_justification(rule)),
        )

    def test_expired_rule_is_high(self):
        rule = make_rule(expiry_date=TODAY - timedelta(days=30))
        findings = checks.check_expiry(rule, TODAY)
        self.assertEqual(findings[0].category, "expired_rule")
        self.assertEqual(findings[0].severity, Severity.HIGH)

    def test_expiring_soon_is_low(self):
        rule = make_rule(expiry_date=TODAY + timedelta(days=10))
        findings = checks.check_expiry(rule, TODAY)
        self.assertEqual(findings[0].category, "expiring_soon")

    def test_no_expiry_date_is_low_for_allow_only(self):
        self.assertEqual(
            checks.check_expiry(make_rule(expiry_date=None), TODAY)[0].category,
            "no_expiry_date",
        )
        self.assertEqual(
            checks.check_expiry(make_rule(expiry_date=None, action="deny"), TODAY), []
        )

    def test_unused_rule(self):
        rule = make_rule(hit_count=0, last_hit_days_ago=200)
        self.assertEqual(checks.check_unused(rule)[0].category, "unused_rule")
        self.assertEqual(checks.check_unused(make_rule(last_hit_days_ago=90)), [])

    def test_disabled_rule_is_info(self):
        findings = checks.check_disabled(make_rule(enabled=False))
        self.assertEqual(findings[0].severity, Severity.INFO)

    def test_clean_rule_has_no_findings(self):
        self.assertEqual(checks.check_rule(make_rule(), TODAY), [])


if __name__ == "__main__":
    unittest.main()
