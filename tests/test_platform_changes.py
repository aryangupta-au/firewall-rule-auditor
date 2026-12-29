import json
import unittest

from firewall_auditor.domain.models import ChangeStatus
from firewall_auditor.services.platform import AuditPlatform
from tests.helpers import TODAY, categories


class PlatformTests(unittest.TestCase):
    def setUp(self):
        self.platform = AuditPlatform(":memory:")
        self.count = self.platform.seed_demo(today=TODAY)

    def test_seed_demo_loads_synthetic_rules(self):
        self.assertGreaterEqual(self.count, 20)
        names = [rule.name for rule in self.platform.list_rules()]
        self.assertIn("TEMP allow all for troubleshooting", names)

    def test_seed_twice_rejected(self):
        with self.assertRaises(ValueError):
            self.platform.seed_demo(today=TODAY)

    def test_dashboard_shape(self):
        dashboard = self.platform.dashboard(today=TODAY)
        self.assertEqual(dashboard["rule_count"], self.count)
        self.assertGreater(dashboard["summary"]["total_findings"], 15)
        self.assertEqual(dashboard["summary"]["posture_grade"], "F")
        self.assertLessEqual(len(dashboard["top_findings"]), 5)

    def test_seed_demonstrates_key_categories(self):
        findings = self.platform.analyse(today=TODAY)
        found = set(categories(findings))
        for expected in (
            "any_any_allow", "shadowed_rule", "redundant_rule",
            "conflicting_rules", "dangerous_port_exposed",
            "management_port_exposed", "broad_source_cidr", "expired_rule",
            "expiring_soon", "unused_rule", "missing_logging",
            "missing_owner", "disabled_rule",
        ):
            self.assertIn(expected, found)

    def test_run_audit_persists_findings(self):
        result = self.platform.run_audit(today=TODAY, actor="tester")
        self.assertGreater(result["summary"]["total_findings"], 0)
        persisted = self.platform.latest_findings()
        self.assertEqual(len(persisted), result["summary"]["total_findings"])
        self.assertEqual(persisted[0]["category"], "any_any_allow")

    def test_add_and_delete_rule(self):
        rule = self.platform.create_rule(
            {"name": "Allow partner SFTP", "action": "allow", "protocol": "tcp",
             "source": "203.0.113.20/32", "destination": "10.0.8.10/32",
             "port": 22, "owner": "Integrations",
             "justification": "Partner file transfer",
             "expiry_date": "2027-06-30"},
            actor="tester",
        )
        self.assertIsNotNone(rule.id)
        self.platform.delete_rule(rule.id, actor="tester")
        with self.assertRaises(KeyError):
            self.platform.get_rule(rule.id)

    def test_duplicate_rule_name_rejected(self):
        with self.assertRaises(ValueError):
            self.platform.create_rule(
                {"name": "Deny all inbound", "action": "deny",
                 "source": "any", "destination": "any"}
            )

    def test_remediation_and_compliance(self):
        plan = self.platform.remediation_plan(today=TODAY)
        self.assertEqual(plan["summary"]["total_actions"], len(plan["plan"]))
        compliance = self.platform.compliance(today=TODAY)
        self.assertTrue(compliance["rows"])
        self.assertIn("illustrative", compliance["disclaimer"].lower())

    def test_reports_json_and_html(self):
        report = json.loads(self.platform.report("json", today=TODAY))
        self.assertEqual(report["rule_count"], self.count)
        self.assertIn("Synthetic", report["disclaimer"])
        html = self.platform.report("html", today=TODAY)
        self.assertIn("Firewall Rule Audit Report", html)
        self.assertIn("TEMP allow all", html)
        with self.assertRaises(ValueError):
            self.platform.report("pdf", today=TODAY)

    def test_html_report_escapes_rule_names(self):
        platform = AuditPlatform(":memory:")
        platform.create_rule(
            {"name": "<script>alert(1)</script>", "action": "allow",
             "source": "any", "destination": "any", "protocol": "any"}
        )
        html = platform.report("html", today=TODAY)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)


class ChangeWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.platform = AuditPlatform(":memory:")
        self.platform.seed_demo(today=TODAY)
        self.temp_rule = next(
            rule for rule in self.platform.list_rules()
            if rule.name.startswith("TEMP allow all")
        )

    def _propose_removal(self):
        return self.platform.propose_change(
            title="Remove temporary any-any rule",
            change_type="remove",
            proposed_by="aryan",
            description="Troubleshooting finished; rule renders deny-all ineffective.",
            target_rule_id=self.temp_rule.id,
        )

    def test_propose_approve_apply_remove(self):
        change = self._propose_removal()
        self.assertEqual(change.status, ChangeStatus.PROPOSED)
        decided = self.platform.decide_change(
            change.id, "approve", decided_by="reviewer", reason="Agreed, remove it"
        )
        self.assertEqual(decided.status, ChangeStatus.APPROVED)
        applied = self.platform.apply_change(change.id, actor="reviewer")
        self.assertEqual(applied.status, ChangeStatus.APPLIED)
        with self.assertRaises(KeyError):
            self.platform.get_rule(self.temp_rule.id)
        # The any-any finding is gone after applying the change.
        findings = self.platform.analyse(today=TODAY)
        self.assertNotIn("any_any_allow", categories(findings))

    def test_proposer_cannot_decide_own_change(self):
        change = self._propose_removal()
        with self.assertRaises(ValueError):
            self.platform.decide_change(change.id, "approve", decided_by="aryan")

    def test_rejected_change_cannot_be_applied(self):
        change = self._propose_removal()
        self.platform.decide_change(change.id, "reject", decided_by="reviewer",
                                    reason="Still troubleshooting")
        with self.assertRaises(ValueError):
            self.platform.apply_change(change.id)

    def test_cannot_decide_twice(self):
        change = self._propose_removal()
        self.platform.decide_change(change.id, "approve", decided_by="reviewer")
        with self.assertRaises(ValueError):
            self.platform.decide_change(change.id, "reject", decided_by="other")

    def test_modify_change_updates_rule(self):
        ssh = next(r for r in self.platform.list_rules() if "SSH" in r.name)
        change = self.platform.propose_change(
            title="Restrict SSH source and enable logging",
            change_type="modify",
            proposed_by="aryan",
            target_rule_id=ssh.id,
            payload={"source_cidr": "10.0.9.0/24", "logging": True,
                     "owner": "Network team"},
        )
        self.platform.decide_change(change.id, "approve", decided_by="reviewer")
        self.platform.apply_change(change.id, actor="reviewer")
        updated = self.platform.get_rule(ssh.id)
        self.assertEqual(updated.source_cidr, "10.0.9.0/24")
        self.assertTrue(updated.logging)
        self.assertEqual(updated.owner, "Network team")

    def test_add_change_creates_rule(self):
        change = self.platform.propose_change(
            title="Add partner SFTP rule",
            change_type="add",
            proposed_by="aryan",
            payload={"name": "Allow partner SFTP", "action": "allow",
                     "source": "203.0.113.20/32", "destination": "10.0.8.10/32",
                     "port": 22, "owner": "Integrations",
                     "justification": "Partner file transfer",
                     "expiry_date": "2027-06-30"},
        )
        self.platform.decide_change(change.id, "approve", decided_by="reviewer")
        self.platform.apply_change(change.id, actor="reviewer")
        names = [rule.name for rule in self.platform.list_rules()]
        self.assertIn("Allow partner SFTP", names)

    def test_invalid_change_requests_rejected(self):
        with self.assertRaises(ValueError):
            self.platform.propose_change(
                title="Remove nothing", change_type="remove", proposed_by="aryan"
            )
        with self.assertRaises(KeyError):
            self.platform.propose_change(
                title="Remove ghost", change_type="remove", proposed_by="aryan",
                target_rule_id=99999,
            )
        with self.assertRaises(ValueError):
            self.platform.propose_change(
                title="Bad field", change_type="modify", proposed_by="aryan",
                target_rule_id=self.temp_rule.id, payload={"nonsense": 1},
            )

    def test_change_workflow_writes_audit_log(self):
        change = self._propose_removal()
        self.platform.decide_change(change.id, "approve", decided_by="reviewer")
        self.platform.apply_change(change.id, actor="reviewer")
        actions = [entry["action"] for entry in self.platform.repo.list_audit()]
        for expected in ("change.proposed", "change.approved", "change.applied",
                         "rule.deleted"):
            self.assertIn(expected, actions)


if __name__ == "__main__":
    unittest.main()
