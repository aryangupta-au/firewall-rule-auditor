"""Rule-set import with per-row quarantine.

Good rows are imported; bad rows (invalid CIDR, unknown action, duplicate
rule name, ...) are quarantined with the reason instead of failing the whole
import — the same pattern used by real migration tooling.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

from firewall_auditor.domain.models import ImportResult, QuarantineRow
from firewall_auditor.services import parser

if TYPE_CHECKING:  # pragma: no cover - typing only
    from firewall_auditor.services.platform import AuditPlatform


def import_rules(
    platform: "AuditPlatform", content: str, source_format: str, actor: str = "system"
) -> ImportResult:
    rows = parser.parse_import(content, source_format)
    result = ImportResult()
    seen_names = {rule.name.lower() for rule in platform.list_rules()}
    next_position = platform.repo.next_position()
    for row_number, row in enumerate(rows, start=1):
        raw = json.dumps(row, default=str)[:500]
        try:
            rules = parser.row_to_rules(row, default_position=next_position)
            for rule in rules:
                if rule.name.lower() in seen_names:
                    raise ValueError(f"duplicate rule name: {rule.name!r}")
            for rule in rules:
                platform.repo.insert_rule(rule)
                seen_names.add(rule.name.lower())
                result.rule_ids.append(int(rule.id or 0))
                result.imported += 1
                next_position = max(next_position, rule.position + 10)
        except ValueError as exc:
            result.quarantined.append(
                QuarantineRow(row_number=row_number, reason=str(exc), raw=raw)
            )
    platform.repo.record_import(source_format, result.imported, result.quarantined)
    platform.audit(
        actor,
        "rules.imported",
        f"format={source_format} imported={result.imported} "
        f"quarantined={len(result.quarantined)}",
    )
    return result
