"""AuditPlatform: the application service used by the API and CLI.

Owns rule management, audit runs, importing, the change-request workflow
(propose -> approve/reject -> apply, with separation of duties) and report
assembly. Every mutating action writes an audit-log entry.
"""

from __future__ import annotations

from datetime import date
from typing import Any

from firewall_auditor.analysis import engine, remediation
from firewall_auditor.domain import compliance, scoring
from firewall_auditor.domain.models import (
    ChangeRequest,
    ChangeStatus,
    ChangeType,
    FirewallRule,
    ImportResult,
)
from firewall_auditor.infra import audit as audit_log
from firewall_auditor.infra import db
from firewall_auditor.infra.repository import Repository, utc_now
from firewall_auditor.services import importer, parser, reporting, seed

MODIFIABLE_FIELDS = {
    "name", "position", "direction", "action", "protocol", "source_cidr",
    "dest_cidr", "port_start", "port_end", "logging", "enabled", "owner",
    "justification", "expiry_date", "hit_count", "last_hit_days_ago",
}


class AuditPlatform:
    def __init__(self, db_path: str = ":memory:") -> None:
        self.connection = db.connect(db_path)
        db.init_schema(self.connection)
        self.repo = Repository(self.connection)

    # -- helpers -------------------------------------------------------------
    def audit(self, actor: str, action: str, detail: str = "") -> None:
        audit_log.record(self.repo, actor, action, detail)

    # -- rules -----------------------------------------------------------------
    def list_rules(self) -> list[FirewallRule]:
        return self.repo.list_rules()

    def get_rule(self, rule_id: int) -> FirewallRule:
        rule = self.repo.get_rule(rule_id)
        if rule is None:
            raise KeyError(f"rule not found: {rule_id}")
        return rule

    def add_rule(self, rule: FirewallRule, actor: str = "system") -> FirewallRule:
        if self.repo.rule_name_exists(rule.name):
            raise ValueError(f"duplicate rule name: {rule.name!r}")
        stored = self.repo.insert_rule(rule)
        self.audit(actor, "rule.created", f"id={stored.id} name={stored.name!r}")
        return stored

    def create_rule(self, data: dict[str, Any], actor: str = "system") -> FirewallRule:
        rules = parser.row_to_rules(data, default_position=self.repo.next_position())
        if len(rules) != 1:
            raise ValueError("create one rule at a time; use import for port lists")
        return self.add_rule(rules[0], actor=actor)

    def delete_rule(self, rule_id: int, actor: str = "system") -> None:
        rule = self.get_rule(rule_id)
        self.repo.delete_rule(rule_id)
        self.audit(actor, "rule.deleted", f"id={rule_id} name={rule.name!r}")

    # -- seeding / importing ---------------------------------------------------
    def seed_demo(self, today: date | None = None, actor: str = "system") -> int:
        if self.repo.list_rules():
            raise ValueError("database already contains rules; seed into a fresh database")
        rules = seed.sample_rules(today or date.today())
        for rule in rules:
            self.repo.insert_rule(rule)
        self.audit(actor, "demo.seeded", f"rules={len(rules)} (synthetic sample data)")
        return len(rules)

    def import_text(
        self, content: str, source_format: str, actor: str = "system"
    ) -> ImportResult:
        return importer.import_rules(self, content, source_format, actor=actor)

    # -- auditing ----------------------------------------------------------------
    def analyse(self, today: date | None = None):
        """Fresh in-memory analysis of the current rule set."""
        return engine.analyse_rules(self.repo.list_rules(), today=today)

    def run_audit(self, today: date | None = None, actor: str = "system") -> dict:
        rules = self.repo.list_rules()
        findings = engine.analyse_rules(rules, today=today)
        summary = scoring.summarise(findings)
        run_id = self.repo.save_audit_run(len(rules), findings, summary["posture_score"])
        self.audit(
            actor, "audit.run",
            f"run={run_id} rules={len(rules)} findings={len(findings)} "
            f"posture={summary['posture_score']}",
        )
        persisted = self.repo.list_findings(run_id)
        return {
            "run_id": run_id,
            "rule_count": len(rules),
            "summary": summary,
            "findings": [finding.to_dict() for finding in persisted],
        }

    def latest_findings(self) -> list[dict]:
        return [finding.to_dict() for finding in self.repo.list_findings()]

    def dashboard(self, today: date | None = None) -> dict:
        rules = self.repo.list_rules()
        findings = engine.analyse_rules(rules, today=today)
        summary = scoring.summarise(findings)
        changes = self.repo.list_changes()
        return {
            "rule_count": len(rules),
            "enabled_rule_count": sum(1 for rule in rules if rule.enabled),
            "allow_rule_count": sum(1 for rule in rules if rule.is_allow and rule.enabled),
            "deny_rule_count": sum(1 for rule in rules if not rule.is_allow and rule.enabled),
            "summary": summary,
            "top_findings": [finding.to_dict() for finding in findings[:5]],
            "open_change_requests": sum(
                1 for change in changes if change.status is ChangeStatus.PROPOSED
            ),
            "quarantined_rows": len(self.repo.list_quarantine()),
        }

    def remediation_plan(self, today: date | None = None) -> dict:
        findings = self.analyse(today=today)
        plan = remediation.build_remediation_plan(findings)
        return {"summary": remediation.remediation_summary(plan), "plan": plan}

    def compliance(self, today: date | None = None) -> dict:
        return compliance.compliance_summary(self.analyse(today=today))

    # -- change requests -----------------------------------------------------------
    def propose_change(
        self,
        title: str,
        change_type: str,
        proposed_by: str,
        description: str = "",
        target_rule_id: int | None = None,
        payload: dict[str, Any] | None = None,
        actor: str | None = None,
    ) -> ChangeRequest:
        change = ChangeRequest(
            title=title,
            change_type=change_type,
            proposed_by=proposed_by,
            description=description,
            target_rule_id=target_rule_id,
            payload=payload or {},
        )
        if change.change_type in {ChangeType.REMOVE, ChangeType.MODIFY}:
            if target_rule_id is None:
                raise ValueError(f"{change.change_type.value} change needs a target_rule_id")
            self.get_rule(target_rule_id)  # raises KeyError when missing
        if change.change_type is ChangeType.MODIFY:
            unknown = set(change.payload) - MODIFIABLE_FIELDS
            if unknown:
                raise ValueError(f"unknown rule fields in payload: {sorted(unknown)}")
            if not change.payload:
                raise ValueError("modify change needs at least one field in payload")
        if change.change_type is ChangeType.ADD and not change.payload:
            raise ValueError("add change needs the new rule in payload")
        stored = self.repo.insert_change(change)
        self.audit(
            actor or proposed_by, "change.proposed",
            f"id={stored.id} type={stored.change_type.value} title={stored.title!r}",
        )
        return stored

    def get_change(self, change_id: int) -> ChangeRequest:
        change = self.repo.get_change(change_id)
        if change is None:
            raise KeyError(f"change request not found: {change_id}")
        return change

    def list_changes(self) -> list[ChangeRequest]:
        return self.repo.list_changes()

    def decide_change(
        self, change_id: int, decision: str, decided_by: str, reason: str = ""
    ) -> ChangeRequest:
        change = self.get_change(change_id)
        if change.status is not ChangeStatus.PROPOSED:
            raise ValueError(
                f"change request {change_id} is {change.status.value}, not proposed"
            )
        decision_key = decision.strip().lower()
        if decision_key not in {"approve", "approved", "reject", "rejected"}:
            raise ValueError("decision must be approve or reject")
        if not decided_by.strip():
            raise ValueError("decided_by is required")
        if decided_by.strip().lower() == change.proposed_by.strip().lower():
            raise ValueError(
                "separation of duties: the proposer cannot decide their own change"
            )
        change.status = (
            ChangeStatus.APPROVED
            if decision_key.startswith("approve")
            else ChangeStatus.REJECTED
        )
        change.decided_by = decided_by.strip()
        change.decision_reason = reason
        change.decided_at = utc_now()
        self.repo.update_change(change)
        self.audit(
            decided_by, f"change.{change.status.value}",
            f"id={change.id} reason={reason!r}",
        )
        return change

    def apply_change(self, change_id: int, actor: str = "system") -> ChangeRequest:
        change = self.get_change(change_id)
        if change.status is not ChangeStatus.APPROVED:
            raise ValueError(
                f"only approved changes can be applied (status is {change.status.value})"
            )
        if change.change_type is ChangeType.REMOVE:
            assert change.target_rule_id is not None
            self.delete_rule(change.target_rule_id, actor=actor)
        elif change.change_type is ChangeType.MODIFY:
            assert change.target_rule_id is not None
            current = self.get_rule(change.target_rule_id)
            merged = current.to_dict()
            merged.pop("ports", None)
            merged.update(change.payload)
            updated = FirewallRule.from_dict(merged)
            if updated.name.lower() != current.name.lower() and self.repo.rule_name_exists(
                updated.name
            ):
                raise ValueError(f"duplicate rule name: {updated.name!r}")
            self.repo.update_rule(updated)
            self.audit(actor, "rule.updated", f"id={updated.id} via change={change.id}")
        else:  # ADD
            self.create_rule(change.payload, actor=actor)
        change.status = ChangeStatus.APPLIED
        self.repo.update_change(change)
        self.audit(actor, "change.applied", f"id={change.id} type={change.change_type.value}")
        return change

    # -- reporting -------------------------------------------------------------------
    def report_data(self, today: date | None = None) -> dict:
        rules = self.repo.list_rules()
        findings = engine.analyse_rules(rules, today=today)
        plan = remediation.build_remediation_plan(findings)
        return {
            "generated_at": utc_now(),
            "rule_count": len(rules),
            "disclaimer": reporting.DISCLAIMER,
            "summary": scoring.summarise(findings),
            "findings": [finding.to_dict() for finding in findings],
            "remediation_plan": plan,
            "remediation_summary": remediation.remediation_summary(plan),
            "compliance": compliance.compliance_summary(findings),
            "rules": [rule.to_dict() for rule in rules],
        }

    def report(self, report_format: str = "json", today: date | None = None) -> str:
        data = self.report_data(today=today)
        fmt = report_format.strip().lower()
        if fmt == "json":
            return reporting.render_json(data)
        if fmt == "html":
            return reporting.render_html(data)
        raise ValueError(f"unsupported report format: {report_format!r} (expected json or html)")
