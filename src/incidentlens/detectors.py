"""Small, explainable detectors that turn raw signals into findings."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from datetime import timedelta

from .models import Evidence, Finding, IncidentBundle, MetricPoint

Detector = Callable[[IncidentBundle], tuple[Finding | None, list[Evidence]]]

_DEPENDENCY_TERMS = re.compile(r"timeout|timed out|connection refused|upstream reset|dns failure|503 from", re.I)
_ERROR_TERMS = re.compile(r"\b5\d\d\b|exception|fatal|error|failed|failure", re.I)


def _metric_values(metrics: Iterable[MetricPoint], names: set[str], window: str) -> list[MetricPoint]:
    return [m for m in metrics if m.name in names and m.window == window]


def detect_error_spike(bundle: IncidentBundle) -> tuple[Finding | None, list[Evidence]]:
    error_logs = [log for log in bundle.logs if log.level in {"ERROR", "CRITICAL", "FATAL"} or _ERROR_TERMS.search(log.message)]
    error_metrics = _metric_values(bundle.metrics, {"http_5xx_rate", "error_rate", "5xx_rate"}, "incident")
    baseline_metrics = _metric_values(bundle.metrics, {"http_5xx_rate", "error_rate", "5xx_rate"}, "baseline")
    evidence: list[Evidence] = [Evidence(log.evidence_id, "log", log.message, log.source, log.timestamp) for log in error_logs]
    evidence.extend(Evidence(m.evidence_id, "metric", f"{m.name}={m.value:.4g} ({m.window})", m.name, m.timestamp) for m in error_metrics + baseline_metrics)
    if not error_logs and not error_metrics:
        return None, []
    current = max((m.value for m in error_metrics), default=0.0)
    baseline = max((m.value for m in baseline_metrics), default=0.0)
    ratio = current / max(baseline, 0.001) if current else 1.0
    confidence = min(0.99, 0.62 + (0.14 if error_logs else 0) + (0.18 if ratio >= 3 else 0.08 if ratio >= 1.5 else 0))
    summary = f"Observed {len(error_logs)} error-like log records"
    if error_metrics:
        summary += f" and an incident error rate of {current:.2%}"
        if baseline_metrics:
            summary += f" versus {baseline:.2%} at baseline"
    return Finding(
        finding_id="F-ERROR-SPIKE",
        title="Application failures increased during the incident",
        summary=summary + ".",
        severity="high" if ratio >= 3 or len(error_logs) >= 3 else "medium",
        confidence=round(confidence, 2),
        detector="error_spike",
        evidence_ids=tuple(e.evidence_id for e in evidence),
        recommendation="Freeze rollout and inspect the first failing request path before attempting a rollback.",
        threshold="error metric is at least 3x baseline or at least three error-like log records",
    ), evidence


def detect_latency_regression(bundle: IncidentBundle) -> tuple[Finding | None, list[Evidence]]:
    names = {"latency_p95", "request_latency_p95", "http_latency_p95"}
    incident = _metric_values(bundle.metrics, names, "incident")
    baseline = _metric_values(bundle.metrics, names, "baseline")
    if not incident or not baseline:
        return None, []
    current = max(incident, key=lambda item: item.value)
    base = max(baseline, key=lambda item: item.value)
    ratio = current.value / max(base.value, 0.001)
    if ratio < 1.5:
        return None, []
    evidence = [
        Evidence(current.evidence_id, "metric", f"{current.name}={current.value:.4g} ms ({current.window})", current.name, current.timestamp),
        Evidence(base.evidence_id, "metric", f"{base.name}={base.value:.4g} ms ({base.window})", base.name, base.timestamp),
    ]
    return Finding(
        finding_id="F-LATENCY-REGRESSION",
        title="Request latency regressed against baseline",
        summary=f"p95 latency rose from {base.value:.0f} ms to {current.value:.0f} ms ({ratio:.1f}x).",
        severity="high" if ratio >= 3 else "medium",
        confidence=0.99,
        detector="latency_regression",
        evidence_ids=tuple(e.evidence_id for e in evidence),
        recommendation="Sample slow requests and compare dependency timings before scaling the service.",
        threshold="incident p95 is at least 1.5x the baseline p95",
    ), evidence


def detect_deployment_correlation(bundle: IncidentBundle) -> tuple[Finding | None, list[Evidence]]:
    candidates = [d for d in bundle.deployments if timedelta(minutes=0) <= bundle.started_at - d.timestamp <= timedelta(hours=2)]
    if not candidates:
        return None, []
    latest = max(candidates, key=lambda deployment: deployment.timestamp)
    age_minutes = (bundle.started_at - latest.timestamp).total_seconds() / 60
    evidence = [Evidence(latest.evidence_id, "deployment", f"{latest.version}: {latest.change_summary}", latest.actor, latest.timestamp)]
    confidence = round(min(0.95, 0.78 + max(0.0, 0.15 - age_minutes / 120)), 2)
    return Finding(
        finding_id="F-DEPLOYMENT-CORRELATION",
        title="A recent deployment is a likely incident trigger",
        summary=f"Version {latest.version} was deployed {age_minutes:.0f} minutes before the incident started.",
        severity="high" if age_minutes <= 30 else "medium",
        confidence=confidence,
        detector="deployment_correlation",
        evidence_ids=tuple(e.evidence_id for e in evidence),
        recommendation="Pause the rollout and compare this version with the last known-good release.",
        threshold="deployment occurred within two hours before incident start",
    ), evidence


def detect_dependency_failure(bundle: IncidentBundle) -> tuple[Finding | None, list[Evidence]]:
    matches = [log for log in bundle.logs if _DEPENDENCY_TERMS.search(log.message)]
    if not matches:
        return None, []
    evidence = [Evidence(log.evidence_id, "log", log.message, log.source, log.timestamp) for log in matches]
    providers = sorted({log.source for log in matches})
    return Finding(
        finding_id="F-DEPENDENCY-FAILURE",
        title="Dependency failures are contributing to the incident",
        summary=f"Found {len(matches)} timeout or upstream failure records from {', '.join(providers)}.",
        severity="high" if len(matches) >= 2 else "medium",
        confidence=round(min(0.95, 0.72 + 0.07 * min(len(matches), 3)), 2),
        detector="dependency_failure",
        evidence_ids=tuple(e.evidence_id for e in evidence),
        recommendation="Check dependency health and retry budgets, then route traffic away from the failing dependency if possible.",
        threshold="at least one timeout or upstream connection failure is present",
    ), evidence


DEFAULT_DETECTORS: tuple[Detector, ...] = (
    detect_error_spike,
    detect_latency_regression,
    detect_deployment_correlation,
    detect_dependency_failure,
)


def run_detectors(
    bundle: IncidentBundle,
    detectors: Iterable[Detector] = DEFAULT_DETECTORS,
) -> tuple[tuple[Finding, ...], tuple[Evidence, ...]]:
    findings: list[Finding] = []
    evidence: list[Evidence] = []
    for detector in detectors:
        finding, detector_evidence = detector(bundle)
        evidence.extend(detector_evidence)
        if finding:
            findings.append(finding)
    findings.sort(key=lambda item: ({"critical": 0, "high": 1, "medium": 2, "low": 3}[item.severity], -item.confidence))
    unique_evidence = {item.evidence_id: item for item in evidence}
    return tuple(findings), tuple(sorted(unique_evidence.values(), key=lambda item: item.evidence_id))
