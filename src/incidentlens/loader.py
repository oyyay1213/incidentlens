"""Validation, normalization, and secret redaction for incident bundles."""

from __future__ import annotations

import json
import math
import re
from pathlib import Path
from typing import Any

from .models import Deployment, IncidentBundle, LogRecord, MetricPoint, parse_timestamp

_SECRET_PATTERNS = (
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(api[_-]?key\s*[=:]\s*)[^\s,;]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(password\s*[=:]\s*)[^\s,;]+"), r"\1[REDACTED]"),
    (re.compile(r"\b\d{12,19}\b"), "[REDACTED_NUMBER]"),
)


def redact(text: str) -> str:
    """Remove common credentials and long numeric identifiers from text."""
    result = text
    for pattern, replacement in _SECRET_PATTERNS:
        result = pattern.sub(replacement, result)
    return result


def _redact_value(value: Any) -> Any:
    """Redact strings recursively while preserving JSON-compatible structure."""
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, list):
        return [_redact_value(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _redact_value(item) for key, item in value.items()}
    return value


def _required(mapping: dict[str, Any], key: str, kind: str) -> Any:
    if key not in mapping:
        raise ValueError(f"{kind} is missing required field '{key}'")
    return mapping[key]


def _string(mapping: dict[str, Any], key: str, kind: str) -> str:
    value = _required(mapping, key, kind)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{kind}.{key} must be a non-empty string")
    return value.strip()


def load_bundle(path: str | Path) -> IncidentBundle:
    """Load and validate a JSON incident bundle from disk."""
    source = Path(path)
    try:
        payload = json.loads(source.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise FileNotFoundError(f"incident bundle not found: {source}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON in {source}: {exc.msg}") from exc
    if not isinstance(payload, dict):
        raise ValueError("incident bundle must be a JSON object")

    logs_payload = payload.get("logs", [])
    metrics_payload = payload.get("metrics", [])
    deployments_payload = payload.get("deployments", [])
    for field_name, value in (("logs", logs_payload), ("metrics", metrics_payload), ("deployments", deployments_payload)):
        if not isinstance(value, list):
            raise ValueError(f"{field_name} must be an array")

    logs: list[LogRecord] = []
    for index, item in enumerate(logs_payload, start=1):
        if not isinstance(item, dict):
            raise ValueError(f"logs[{index - 1}] must be an object")
        logs.append(LogRecord(
            timestamp=parse_timestamp(_string(item, "timestamp", f"logs[{index - 1}]")),
            level=_string(item, "level", f"logs[{index - 1}]").upper(),
            message=redact(_string(item, "message", f"logs[{index - 1}]")),
            source=_string(item, "source", f"logs[{index - 1}]"),
            evidence_id=f"LOG-{index:03d}",
        ))

    metrics: list[MetricPoint] = []
    for index, item in enumerate(metrics_payload, start=1):
        if not isinstance(item, dict):
            raise ValueError(f"metrics[{index - 1}] must be an object")
        raw_value = _required(item, "value", f"metrics[{index - 1}]")
        if isinstance(raw_value, bool) or not isinstance(raw_value, (int, float)):
            raise ValueError(f"metrics[{index - 1}].value must be numeric")
        if not math.isfinite(float(raw_value)) or float(raw_value) < 0:
            raise ValueError(f"metrics[{index - 1}].value must be a finite non-negative number")
        labels = item.get("labels", {})
        if not isinstance(labels, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in labels.items()):
            raise ValueError(f"metrics[{index - 1}].labels must be an object of strings")
        window = str(item.get("window", "incident")).lower()
        if window not in {"incident", "baseline"}:
            raise ValueError(f"metrics[{index - 1}].window must be 'incident' or 'baseline'")
        metrics.append(MetricPoint(
            timestamp=parse_timestamp(_string(item, "timestamp", f"metrics[{index - 1}]")),
            name=_string(item, "name", f"metrics[{index - 1}]").lower(),
            value=float(raw_value),
            evidence_id=f"METRIC-{index:03d}",
            window=window,
            labels=dict(labels),
        ))

    deployments: list[Deployment] = []
    for index, item in enumerate(deployments_payload, start=1):
        if not isinstance(item, dict):
            raise ValueError(f"deployments[{index - 1}] must be an object")
        deployments.append(Deployment(
            timestamp=parse_timestamp(_string(item, "timestamp", f"deployments[{index - 1}]")),
            version=_string(item, "version", f"deployments[{index - 1}]"),
            actor=_string(item, "actor", f"deployments[{index - 1}]"),
            change_summary=redact(_string(item, "change_summary", f"deployments[{index - 1}]")),
            evidence_id=f"DEPLOY-{index:03d}",
        ))

    context = payload.get("context", {})
    if not isinstance(context, dict):
        raise ValueError("context must be an object")
    return IncidentBundle(
        incident_id=_string(payload, "incident_id", "bundle"),
        service=_string(payload, "service", "bundle"),
        started_at=parse_timestamp(_string(payload, "started_at", "bundle")),
        logs=tuple(logs),
        metrics=tuple(metrics),
        deployments=tuple(deployments),
        context=_redact_value(context),
    )
