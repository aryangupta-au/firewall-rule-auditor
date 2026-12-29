"""Repository: all SQL for rules, findings, changes, imports and audit."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone

from firewall_auditor.domain.models import ChangeRequest, Finding, FirewallRule


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _rule_from_row(row: sqlite3.Row) -> FirewallRule:
    return FirewallRule(
        id=row["id"],
        name=row["name"],
        position=row["position"],
        direction=row["direction"],
        action=row["action"],
        protocol=row["protocol"],
        source_cidr=row["source_cidr"],
        dest_cidr=row["dest_cidr"],
        port_start=row["port_start"],
        port_end=row["port_end"],
        logging=bool(row["logging"]),
        enabled=bool(row["enabled"]),
        owner=row["owner"],
        justification=row["justification"],
        expiry_date=row["expiry_date"],
        hit_count=row["hit_count"],
        last_hit_days_ago=row["last_hit_days_ago"],
    )


def _finding_from_row(row: sqlite3.Row) -> Finding:
    return Finding(
        id=row["id"],
        rule_id=row["rule_id"],
        rule_name=row["rule_name"],
        related_rule_id=row["related_rule_id"],
        related_rule_name=row["related_rule_name"],
        category=row["category"],
        severity=row["severity"],
        title=row["title"],
        detail=row["detail"],
        recommendation=row["recommendation"],
        risk_score=row["risk_score"],
    )


def _change_from_row(row: sqlite3.Row) -> ChangeRequest:
    return ChangeRequest(
        id=row["id"],
        title=row["title"],
        change_type=row["change_type"],
        description=row["description"],
        target_rule_id=row["target_rule_id"],
        payload=json.loads(row["payload"] or "{}"),
        proposed_by=row["proposed_by"],
        status=row["status"],
        decided_by=row["decided_by"],
        decision_reason=row["decision_reason"],
        created_at=row["created_at"],
        decided_at=row["decided_at"],
    )


class Repository:
    def __init__(self, connection: sqlite3.Connection) -> None:
        self.conn = connection

    # -- rules -------------------------------------------------------------
    def insert_rule(self, rule: FirewallRule) -> FirewallRule:
        cursor = self.conn.execute(
            """
            INSERT INTO rules (name, position, direction, action, protocol,
                source_cidr, dest_cidr, port_start, port_end, logging, enabled,
                owner, justification, expiry_date, hit_count, last_hit_days_ago)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                rule.name, rule.position, rule.direction.value, rule.action.value,
                rule.protocol.value, rule.source_cidr, rule.dest_cidr,
                rule.port_start, rule.port_end, int(rule.logging), int(rule.enabled),
                rule.owner, rule.justification,
                rule.expiry_date.isoformat() if rule.expiry_date else None,
                rule.hit_count, rule.last_hit_days_ago,
            ),
        )
        self.conn.commit()
        rule.id = cursor.lastrowid
        return rule

    def update_rule(self, rule: FirewallRule) -> FirewallRule:
        self.conn.execute(
            """
            UPDATE rules SET name=?, position=?, direction=?, action=?, protocol=?,
                source_cidr=?, dest_cidr=?, port_start=?, port_end=?, logging=?,
                enabled=?, owner=?, justification=?, expiry_date=?, hit_count=?,
                last_hit_days_ago=? WHERE id=?
            """,
            (
                rule.name, rule.position, rule.direction.value, rule.action.value,
                rule.protocol.value, rule.source_cidr, rule.dest_cidr,
                rule.port_start, rule.port_end, int(rule.logging), int(rule.enabled),
                rule.owner, rule.justification,
                rule.expiry_date.isoformat() if rule.expiry_date else None,
                rule.hit_count, rule.last_hit_days_ago, rule.id,
            ),
        )
        self.conn.commit()
        return rule

    def delete_rule(self, rule_id: int) -> bool:
        cursor = self.conn.execute("DELETE FROM rules WHERE id = ?", (rule_id,))
        self.conn.commit()
        return cursor.rowcount > 0

    def get_rule(self, rule_id: int) -> FirewallRule | None:
        row = self.conn.execute("SELECT * FROM rules WHERE id = ?", (rule_id,)).fetchone()
        return _rule_from_row(row) if row else None

    def list_rules(self) -> list[FirewallRule]:
        rows = self.conn.execute(
            "SELECT * FROM rules ORDER BY position ASC, id ASC"
        ).fetchall()
        return [_rule_from_row(row) for row in rows]

    def rule_name_exists(self, name: str) -> bool:
        row = self.conn.execute(
            "SELECT 1 FROM rules WHERE lower(name) = lower(?) LIMIT 1", (name,)
        ).fetchone()
        return row is not None

    def next_position(self) -> int:
        row = self.conn.execute(
            "SELECT COALESCE(MAX(position), 0) AS max_pos FROM rules"
        ).fetchone()
        return int(row["max_pos"]) + 10

    # -- audit runs and findings -------------------------------------------
    def save_audit_run(
        self, rule_count: int, findings: list[Finding], posture_score: int
    ) -> int:
        cursor = self.conn.execute(
            "INSERT INTO audit_runs (run_at, rule_count, finding_count, posture_score) "
            "VALUES (?, ?, ?, ?)",
            (utc_now(), rule_count, len(findings), posture_score),
        )
        run_id = cursor.lastrowid
        self.conn.executemany(
            """
            INSERT INTO findings (run_id, rule_id, rule_name, related_rule_id,
                related_rule_name, category, severity, title, detail,
                recommendation, risk_score)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    run_id, f.rule_id, f.rule_name, f.related_rule_id,
                    f.related_rule_name, f.category, f.severity.value, f.title,
                    f.detail, f.recommendation, f.risk_score,
                )
                for f in findings
            ],
        )
        self.conn.commit()
        return int(run_id)

    def latest_run_id(self) -> int | None:
        row = self.conn.execute("SELECT MAX(id) AS max_id FROM audit_runs").fetchone()
        return row["max_id"]

    def list_findings(self, run_id: int | None = None) -> list[Finding]:
        run = run_id if run_id is not None else self.latest_run_id()
        if run is None:
            return []
        rows = self.conn.execute(
            "SELECT * FROM findings WHERE run_id = ? ORDER BY risk_score DESC, id ASC",
            (run,),
        ).fetchall()
        return [_finding_from_row(row) for row in rows]

    # -- change requests -----------------------------------------------------
    def insert_change(self, change: ChangeRequest) -> ChangeRequest:
        if not change.created_at:
            change.created_at = utc_now()
        cursor = self.conn.execute(
            """
            INSERT INTO change_requests (title, change_type, description,
                target_rule_id, payload, proposed_by, status, decided_by,
                decision_reason, created_at, decided_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                change.title, change.change_type.value, change.description,
                change.target_rule_id, json.dumps(change.payload),
                change.proposed_by, change.status.value, change.decided_by,
                change.decision_reason, change.created_at, change.decided_at,
            ),
        )
        self.conn.commit()
        change.id = cursor.lastrowid
        return change

    def update_change(self, change: ChangeRequest) -> ChangeRequest:
        self.conn.execute(
            """
            UPDATE change_requests SET title=?, change_type=?, description=?,
                target_rule_id=?, payload=?, proposed_by=?, status=?,
                decided_by=?, decision_reason=?, decided_at=? WHERE id=?
            """,
            (
                change.title, change.change_type.value, change.description,
                change.target_rule_id, json.dumps(change.payload),
                change.proposed_by, change.status.value, change.decided_by,
                change.decision_reason, change.decided_at, change.id,
            ),
        )
        self.conn.commit()
        return change

    def get_change(self, change_id: int) -> ChangeRequest | None:
        row = self.conn.execute(
            "SELECT * FROM change_requests WHERE id = ?", (change_id,)
        ).fetchone()
        return _change_from_row(row) if row else None

    def list_changes(self) -> list[ChangeRequest]:
        rows = self.conn.execute(
            "SELECT * FROM change_requests ORDER BY id ASC"
        ).fetchall()
        return [_change_from_row(row) for row in rows]

    # -- imports and quarantine ----------------------------------------------
    def record_import(self, source_format: str, imported: int, quarantined: list) -> int:
        cursor = self.conn.execute(
            "INSERT INTO imports (created_at, source_format, imported, quarantined) "
            "VALUES (?, ?, ?, ?)",
            (utc_now(), source_format, imported, len(quarantined)),
        )
        import_id = int(cursor.lastrowid)
        self.conn.executemany(
            "INSERT INTO quarantine (import_id, row_number, reason, raw) VALUES (?, ?, ?, ?)",
            [(import_id, row.row_number, row.reason, row.raw) for row in quarantined],
        )
        self.conn.commit()
        return import_id

    def list_quarantine(self) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM quarantine ORDER BY id ASC"
        ).fetchall()
        return [dict(row) for row in rows]

    # -- audit log -------------------------------------------------------------
    def add_audit(self, actor: str, action: str, detail: str = "") -> None:
        self.conn.execute(
            "INSERT INTO audit_log (created_at, actor, action, detail) VALUES (?, ?, ?, ?)",
            (utc_now(), actor, action, detail),
        )
        self.conn.commit()

    def list_audit(self, limit: int = 100) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(row) for row in rows]
