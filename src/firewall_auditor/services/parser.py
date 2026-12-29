"""Parse and normalise firewall rule exports (CSV / JSON).

Real exports vary by vendor, so common column aliases are accepted
(``src``, ``source``, ``source_cidr`` ...) and values are normalised:
permit/accept become allow, drop/reject become deny, bare IPs become /32,
and comma-separated port lists expand into one rule per port range.
"""

from __future__ import annotations

import csv
import io
import json
from typing import Any

from firewall_auditor.domain import networks
from firewall_auditor.domain.models import FirewallRule

MAX_IMPORT_ROWS = 5000

ALIASES: dict[str, tuple[str, ...]] = {
    "name": ("name", "rule_name", "rule"),
    "position": ("position", "order", "priority", "seq"),
    "direction": ("direction", "dir"),
    "action": ("action", "decision"),
    "protocol": ("protocol", "proto"),
    "source_cidr": ("source_cidr", "source", "src", "source_network", "src_cidr"),
    "dest_cidr": ("dest_cidr", "destination", "dest", "dst", "destination_cidr", "dst_cidr"),
    "ports": ("ports", "port", "dest_port", "destination_port", "dport"),
    "port_start": ("port_start",),
    "port_end": ("port_end",),
    "logging": ("logging", "log", "log_enabled"),
    "enabled": ("enabled", "active", "status"),
    "owner": ("owner", "rule_owner", "team"),
    "justification": ("justification", "business_justification", "reason", "purpose"),
    "expiry_date": ("expiry_date", "expiry", "expires", "review_date"),
    "hit_count": ("hit_count", "hits", "match_count"),
    "last_hit_days_ago": ("last_hit_days_ago", "days_since_last_hit"),
}

ACTION_ALIASES = {
    "allow": "allow", "permit": "allow", "accept": "allow", "pass": "allow",
    "deny": "deny", "drop": "deny", "reject": "deny", "block": "deny",
}
PROTOCOL_ALIASES = {
    "tcp": "tcp", "udp": "udp", "icmp": "icmp",
    "any": "any", "all": "any", "*": "any", "ip": "any",
}
DIRECTION_ALIASES = {
    "inbound": "inbound", "in": "inbound", "ingress": "inbound",
    "outbound": "outbound", "out": "outbound", "egress": "outbound",
}


def normalise_row(row: dict[str, Any]) -> dict[str, Any]:
    """Map vendor column names onto the canonical field names."""
    lowered = {str(key).strip().lower(): value for key, value in row.items()}
    normalised: dict[str, Any] = {}
    for field, aliases in ALIASES.items():
        for alias in aliases:
            if alias in lowered and lowered[alias] not in (None, ""):
                normalised[field] = lowered[alias]
                break
    return normalised


def parse_bool(value: Any, default: bool = True) -> bool:
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in {"true", "yes", "y", "1", "on", "enabled", "active"}:
        return True
    if text in {"false", "no", "n", "0", "off", "disabled", "inactive"}:
        return False
    raise ValueError(f"invalid boolean value: {value!r}")


def _parse_int(value: Any, field: str) -> int:
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"invalid {field}: {value!r}") from exc


def _mapped(value: Any, mapping: dict[str, str], field: str, default: str) -> str:
    if value is None or value == "":
        return default
    key = str(value).strip().lower()
    if key not in mapping:
        raise ValueError(f"invalid {field}: {value!r}")
    return mapping[key]


def row_to_rules(row: dict[str, Any], default_position: int = 10) -> list[FirewallRule]:
    """Convert one export row into one or more normalised rules.

    Raises ``ValueError`` with a human-readable reason when the row cannot
    be imported; the importer quarantines such rows instead of failing.
    """
    data = normalise_row(row)
    for required in ("name", "action", "source_cidr", "dest_cidr"):
        if required not in data:
            raise ValueError(f"missing required field: {required}")
    position = (
        _parse_int(data["position"], "position")
        if "position" in data
        else default_position
    )
    protocol = _mapped(data.get("protocol"), PROTOCOL_ALIASES, "protocol", "tcp")
    if "port_start" in data or "port_end" in data:
        port_ranges = [
            (
                _parse_int(data.get("port_start", data.get("port_end")), "port_start"),
                _parse_int(data.get("port_end", data.get("port_start")), "port_end"),
            )
        ]
    elif protocol == "icmp":
        port_ranges = [(None, None)]  # type: ignore[list-item]
    else:
        port_ranges = networks.parse_port_spec(data.get("ports", "any"))
    rules: list[FirewallRule] = []
    for index, (port_start, port_end) in enumerate(port_ranges):
        name = str(data["name"]).strip()
        if len(port_ranges) > 1:
            name = f"{name} ({index + 1})"
        rules.append(
            FirewallRule(
                name=name,
                position=position + index,
                direction=_mapped(data.get("direction"), DIRECTION_ALIASES, "direction", "inbound"),
                action=_mapped(data.get("action"), ACTION_ALIASES, "action", "deny"),
                protocol=protocol,
                source_cidr=str(data["source_cidr"]),
                dest_cidr=str(data["dest_cidr"]),
                port_start=port_start,
                port_end=port_end,
                logging=parse_bool(data.get("logging"), default=True),
                enabled=parse_bool(data.get("enabled"), default=True),
                owner=str(data.get("owner", "") or ""),
                justification=str(data.get("justification", "") or ""),
                expiry_date=data.get("expiry_date"),
                hit_count=_parse_int(data["hit_count"], "hit_count") if "hit_count" in data else 0,
                last_hit_days_ago=(
                    _parse_int(data["last_hit_days_ago"], "last_hit_days_ago")
                    if "last_hit_days_ago" in data
                    else None
                ),
            )
        )
    return rules


def parse_csv_text(content: str) -> list[dict[str, Any]]:
    """Parse CSV text with a header row into a list of row dicts."""
    reader = csv.DictReader(io.StringIO(content))
    if reader.fieldnames is None:
        raise ValueError("CSV content has no header row")
    rows = [dict(row) for row in reader if any((v or "").strip() for v in row.values())]
    if len(rows) > MAX_IMPORT_ROWS:
        raise ValueError(f"import exceeds {MAX_IMPORT_ROWS} rows")
    return rows


def parse_json_text(content: str) -> list[dict[str, Any]]:
    """Parse JSON: either a list of rules or an object with a ``rules`` list."""
    try:
        payload = json.loads(content)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON: {exc.msg}") from exc
    if isinstance(payload, dict):
        payload = payload.get("rules")
    if not isinstance(payload, list):
        raise ValueError("JSON import must be a list of rules or an object with a rules list")
    if len(payload) > MAX_IMPORT_ROWS:
        raise ValueError(f"import exceeds {MAX_IMPORT_ROWS} rows")
    for item in payload:
        if not isinstance(item, dict):
            raise ValueError("each JSON rule must be an object")
    return payload


def parse_import(content: str, source_format: str) -> list[dict[str, Any]]:
    fmt = source_format.strip().lower()
    if fmt == "csv":
        return parse_csv_text(content)
    if fmt == "json":
        return parse_json_text(content)
    raise ValueError(f"unsupported import format: {source_format!r} (expected csv or json)")
