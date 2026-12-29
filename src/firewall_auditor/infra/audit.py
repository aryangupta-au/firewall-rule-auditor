"""Audit-log helper: one entry per mutating action."""

from __future__ import annotations

from firewall_auditor.infra.repository import Repository


def record(repo: Repository, actor: str, action: str, detail: str = "") -> None:
    repo.add_audit(actor or "system", action, detail)
