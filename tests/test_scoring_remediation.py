import unittest

from firewall_auditor.analysis import remediation
from firewall_auditor.domain import compliance, scoring
from firewall_auditor.domain.models import Finding, Severity


def finding(category="any_any_allow", severity=Severity.CRITICAL, risk=98):
    return Finding(
        category=category, severity=severity, title="t", detail="d",
        recommendation="r", risk_score=risk, rule_name="Rule A",
    )


class ScoringTests(unittest.TestCase):
    def test_risk_score_clamped(self):
        self.assertEqual(scoring.risk_score(Severity.CRITICAL, 50), 100)
        self.assertEqual(scoring.risk_score(Severity.INFO, -50), 0)

    def test_exposure_modifier(self):
        self.assertGreater(
            scoring.exposure_modifier("any"), scoring.exposure_modifier("private")
        )

    def test_posture_score_clean_is_100(self):
        self.assertEqual(scoring.posture_score([]), 100)
        self.assertEqual(scoring.posture_grade(100), "A")

    def test_posture_score_drops_with_findings(self):
        score = scoring.posture_score([finding(), finding(severity=Severity.HIGH)])
        self.assertLess(score, 100)
        self.assertGreaterEqual(score, 0)

    def test_grade_bands(self):
        self.assertEqual(scoring.posture_grade(90), "A")
        self.assertEqual(scoring.posture_grade(75), "B")
        self.assertEqual(scoring.posture_grade(60), "C")
        self.assertEqual(scoring.posture_grade(40), "D")
        self.assertEqual(scoring.posture_grade(0), "F")

    def test_prioritise_orders_by_risk(self):
        low = finding(severity=Severity.LOW, risk=20)
        high = finding(severity=Severity.HIGH, risk=70)
        ordered = scoring.prioritise([low, high])
        self.assertEqual(ordered[0].severity, Severity.HIGH)

    def test_summarise_counts(self):
        summary = scoring.summarise([finding(), finding(severity=Severity.LOW, risk=20)])
        self.assertEqual(summary["total_findings"], 2)
        self.assertEqual(summary["by_severity"]["critical"], 1)
        self.assertEqual(summary["highest_risk_score"], 98)


class RemediationTests(unittest.TestCase):
    def test_plan_priorities_and_due_days(self):
        plan = remediation.build_remediation_plan(
            [finding(), finding(category="missing_logging",
                                severity=Severity.MEDIUM, risk=45)]
        )
        self.assertEqual(plan[0]["priority"], 1)
        self.assertEqual(plan[0]["due_within_days"], 7)
        self.assertEqual(plan[1]["due_within_days"], 90)
        self.assertIn("any-to-any", plan[0]["action"])

    def test_every_category_has_remediation_action(self):
        for category in compliance.CATEGORY_COMPLIANCE:
            self.assertIn(category, remediation.REMEDIATION_ACTIONS)

    def test_remediation_summary(self):
        plan = remediation.build_remediation_plan([finding()])
        summary = remediation.remediation_summary(plan)
        self.assertEqual(summary["total_actions"], 1)
        self.assertEqual(summary["by_severity"]["critical"], 1)


class ComplianceTests(unittest.TestCase):
    def test_summary_groups_by_category(self):
        result = compliance.compliance_summary([finding(), finding()])
        self.assertEqual(result["rows"][0]["finding_count"], 2)
        self.assertIn("disclaimer", result)
        self.assertTrue(result["rows"][0]["nist_csf"])

    def test_unknown_category_unmapped_not_crash(self):
        result = compliance.compliance_summary([finding(category="mystery")])
        self.assertEqual(result["rows"][0]["theme"], "Unmapped")


if __name__ == "__main__":
    unittest.main()
