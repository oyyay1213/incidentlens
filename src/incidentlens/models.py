"""Typed domain objects used throughout IncidentLens."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


def parse_timestamp(value: str) -> datetime:
    """Parse an ISO-8601 timestamp and normalize it to UTC."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("timestamp must be a non-empty ISO-8601 string")
    normalized = value.strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ValueError(f"invalid ISO-8601 timestamp: {value}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


@dataclass(frozen=True)
class LogRecord:
    timestamp: datetime
    level: str
    message: str
    source: str
    evidence_id: str


@dataclass(frozen=True)
class MetricPoint:
    timestamp: datetime
    name: str
    value: float
    evidence_id: str
    window: str = "incident"
    labels: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class Deployment:
    timestamp: datetime
    version: str
    actor: str
    change_summary: str
    evidence_id: str


@dataclass(frozen=True)
class IncidentBundle:
    incident_id: str
    service: str
    started_at: datetime
    logs: tuple[LogRecord, ...] = ()
    metrics: tuple[MetricPoint, ...] = ()
    deployments: tuple[Deployment, ...] = ()
    context: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Evidence:
    evidence_id: str
    kind: str
    summary: str
    source: str
    observed_at: datetime | None = None


@dataclass(frozen=True)
class Finding:
    finding_id: str
    title: str
    summary: str
    severity: str
    confidence: float
    detector: str
    evidence_ids: tuple[str, ...]
    recommendation: str
    threshold: str


@dataclass(frozen=True)
class Action:
    priority: int
    title: str
    rationale: str
    reversible: bool


@dataclass(frozen=True)
class AuditEvent:
    step: str
    status: str
    detail: str


@dataclass(frozen=True)
class TriageReport:
    incident_id: str
    service: str
    decision: str
    risk: str
    findings: tuple[Finding, ...]
    actions: tuple[Action, ...]
    evidence: tuple[Evidence, ...]
    audit_trail: tuple[AuditEvent, ...]
    generated_at: datetime
