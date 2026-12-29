"""Core domain models: firewall rules, findings and change requests."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date
from enum import Enum
from typing import Any

from firewall_auditor.domain import networks


class Action(str, Enum):
    ALLOW = "allow"
    DENY = "deny"


class Protocol(str, Enum):
    TCP = "tcp"
    UDP = "udp"
    ICMP = "icmp"
    ANY = "any"


class Direction(str, Enum):
    INBOUND = "inbound"
    OUTBOUND = "outbound"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        """Lower is more severe (critical = 0)."""
        return _SEVERITY_RANK[self]


_SEVERITY_RANK = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


class ChangeType(str, Enum):
    REMOVE = "remove"
    MODIFY = "modify"
    ADD = "add"


class ChangeStatus(str, Enum):
    PROPOSED = "proposed"
    APPROVED = "approved"
    REJECTED = "rejected"
    APPLIED = "applied"


def _coerce_enum(enum_cls: type[Enum], value: Any, field_name: str) -> Any:
    if isinstance(value, enum_cls):
        return value
    try:
        return enum_cls(str(value).strip().lower())
    except ValueError as exc:
        allowed = ", ".join(member.value for member in enum_cls)
        raise ValueError(f"invalid {field_name}: {value!r} (expected one of: {allowed})") from exc


def _coerce_date(value: Any) -> date | None:
    if value is None or value == "":
        return None
    if isinstance(value, date):
        return value
    try:
        return date.fromisoformat(str(value).strip())
    except ValueError as exc:
        raise ValueError(f"invalid expiry date (expected YYYY-MM-DD): {value!r}") from exc


@dataclass
class FirewallRule:
    """One normalised firewall rule.

    ``source_cidr`` / ``dest_cidr`` are stored in canonical CIDR form.
    ``port_start``/``port_end`` are ``None`` only for ICMP; for TCP/UDP/ANY a
    missing range means all ports (1-65535), which the auditor then flags.
    """

    name: str
    position: int
    direction: Direction
    action: Action
    protocol: Protocol
    source_cidr: str
    dest_cidr: str
    port_start: int | None = None
    port_end: int | None = None
    logging: bool = True
    enabled: bool = True
    owner: str = ""
    justification: str = ""
    expiry_date: date | None = None
    hit_count: int = 0
    last_hit_days_ago: int | None = None
    id: int | None = None

    def __post_init__(self) -> None:
        self.name = str(self.name).strip()
        self.direction = _coerce_enum(Direction, self.direction, "direction")
        self.action = _coerce_enum(Action, self.action, "action")
        self.protocol = _coerce_enum(Protocol, self.protocol, "protocol")
        self.source_cidr = str(networks.parse_network(self.source_cidr))
        self.dest_cidr = str(networks.parse_network(self.dest_cidr))
        self.owner = str(self.owner or "").strip()
        self.justification = str(self.justification or "").strip()
        self.expiry_date = _coerce_date(self.expiry_date)
        self.position = int(self.position)
        self.hit_count = int(self.hit_count or 0)
        if self.last_hit_days_ago is not None:
            self.last_hit_days_ago = int(self.last_hit_days_ago)
        if self.protocol is Protocol.ICMP:
            self.port_start = None
            self.port_end = None
        elif self.port_start is None and self.port_end is None:
            self.port_start, self.port_end = networks.MIN_PORT, networks.MAX_PORT
        elif self.port_start is None or self.port_end is None:
            single = self.port_start if self.port_start is not None else self.port_end
            self.port_start = self.port_end = int(single)  # type: ignore[arg-type]
        else:
            self.port_start, self.port_end = int(self.port_start), int(self.port_end)
        self.validate()

    def validate(self) -> None:
        if not self.name:
            raise ValueError("rule name is required")
        if self.position < 1:
            raise ValueError("rule position must be 1 or greater")
        if self.hit_count < 0:
            raise ValueError("hit_count cannot be negative")
        if self.last_hit_days_ago is not None and self.last_hit_days_ago < 0:
            raise ValueError("last_hit_days_ago cannot be negative")
        if self.protocol is not Protocol.ICMP:
            assert self.port_start is not None and self.port_end is not None
            if not (networks.MIN_PORT <= self.port_start <= networks.MAX_PORT):
                raise ValueError(f"port_start out of range: {self.port_start}")
            if not (networks.MIN_PORT <= self.port_end <= networks.MAX_PORT):
                raise ValueError(f"port_end out of range: {self.port_end}")
            if self.port_start > self.port_end:
                raise ValueError("port_start must not exceed port_end")

    # -- derived views -----------------------------------------------------
    @property
    def source_network(self) -> networks.Network:
        return networks.parse_network(self.source_cidr)

    @property
    def dest_network(self) -> networks.Network:
        return networks.parse_network(self.dest_cidr)

    @property
    def ports_label(self) -> str:
        if self.protocol is Protocol.ICMP:
            return "n/a (icmp)"
        return networks.format_port_range(self.port_start, self.port_end)

    @property
    def is_allow(self) -> bool:
        return self.action is Action.ALLOW

    def is_expired(self, today: date) -> bool:
        return self.expiry_date is not None and self.expiry_date < today

    def days_until_expiry(self, today: date) -> int | None:
        if self.expiry_date is None:
            return None
        return (self.expiry_date - today).days

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "position": self.position,
            "direction": self.direction.value,
            "action": self.action.value,
            "protocol": self.protocol.value,
            "source_cidr": self.source_cidr,
            "dest_cidr": self.dest_cidr,
            "port_start": self.port_start,
            "port_end": self.port_end,
            "ports": self.ports_label,
            "logging": self.logging,
            "enabled": self.enabled,
            "owner": self.owner,
            "justification": self.justification,
            "expiry_date": self.expiry_date.isoformat() if self.expiry_date else None,
            "hit_count": self.hit_count,
            "last_hit_days_ago": self.last_hit_days_ago,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "FirewallRule":
        return cls(
            id=data.get("id"),
            name=data["name"],
            position=data.get("position", 1),
            direction=data.get("direction", "inbound"),
            action=data.get("action", "deny"),
            protocol=data.get("protocol", "tcp"),
            source_cidr=data["source_cidr"],
            dest_cidr=data["dest_cidr"],
            port_start=data.get("port_start"),
            port_end=data.get("port_end"),
            logging=bool(data.get("logging", True)),
            enabled=bool(data.get("enabled", True)),
            owner=data.get("owner", "") or "",
            justification=data.get("justification", "") or "",
            expiry_date=data.get("expiry_date"),
            hit_count=data.get("hit_count", 0) or 0,
            last_hit_days_ago=data.get("last_hit_days_ago"),
        )


@dataclass
class Finding:
    """One audit finding against a rule (or the rule set as a whole)."""

    category: str
    severity: Severity
    title: str
    detail: str
    recommendation: str
    risk_score: int = 0
    rule_id: int | None = None
    rule_name: str = ""
    related_rule_id: int | None = None
    related_rule_name: str = ""
    id: int | None = None

    def __post_init__(self) -> None:
        self.severity = _coerce_enum(Severity, self.severity, "severity")
        self.risk_score = max(0, min(100, int(self.risk_score)))

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "related_rule_id": self.related_rule_id,
            "related_rule_name": self.related_rule_name,
            "category": self.category,
            "severity": self.severity.value,
            "title": self.title,
            "detail": self.detail,
            "recommendation": self.recommendation,
            "risk_score": self.risk_score,
        }


@dataclass
class ChangeRequest:
    """A proposed rule change with separation-of-duties approval."""

    title: str
    change_type: ChangeType
    proposed_by: str
    description: str = ""
    target_rule_id: int | None = None
    payload: dict[str, Any] = field(default_factory=dict)
    status: ChangeStatus = ChangeStatus.PROPOSED
    decided_by: str = ""
    decision_reason: str = ""
    created_at: str = ""
    decided_at: str = ""
    id: int | None = None

    def __post_init__(self) -> None:
        self.title = str(self.title).strip()
        self.proposed_by = str(self.proposed_by).strip()
        self.change_type = _coerce_enum(ChangeType, self.change_type, "change_type")
        self.status = _coerce_enum(ChangeStatus, self.status, "status")
        if not self.title:
            raise ValueError("change request title is required")
        if not self.proposed_by:
            raise ValueError("proposed_by is required")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "change_type": self.change_type.value,
            "description": self.description,
            "target_rule_id": self.target_rule_id,
            "payload": self.payload,
            "proposed_by": self.proposed_by,
            "status": self.status.value,
            "decided_by": self.decided_by,
            "decision_reason": self.decision_reason,
            "created_at": self.created_at,
            "decided_at": self.decided_at,
        }


@dataclass
class QuarantineRow:
    """An import row that failed validation, kept with its reason."""

    row_number: int
    reason: str
    raw: str

    def to_dict(self) -> dict[str, Any]:
        return {"row_number": self.row_number, "reason": self.reason, "raw": self.raw}


@dataclass
class ImportResult:
    imported: int = 0
    rule_ids: list[int] = field(default_factory=list)
    quarantined: list[QuarantineRow] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "imported": self.imported,
            "rule_ids": self.rule_ids,
            "quarantined_count": len(self.quarantined),
            "quarantined": [row.to_dict() for row in self.quarantined],
        }
