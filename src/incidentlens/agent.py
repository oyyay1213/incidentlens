"""IncidentLens analysis orchestration and safety policy."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime, timezone
from typing import Protocol

from .detectors import DEFAULT_DETECTORS, Detector, run_detectors
from .models import Action, AuditEvent, Finding, IncidentBundle, TriageReport


class ModelProvider(Protocol):
    """Optional narrative model interface. It cannot change evidence or policy."""

    def summarize(self, report: TriageReport) -> str: ...


class IncidentAgent:
    """Run a deterministic, auditable incident triage plan."""

    def __init__(self, detectors: Iterable[Detector] = DEFAULT_DETECTORS, block_confidence: float = 0.70) -> None:
        if not 0.0 <= block_confidence <= 1.0:
            raise ValueError("block_confidence must be between 0 and 1")
        self._detectors = tuple(detectors)
        self._block_confidence = block_confidence

    def analyze(self, bundle: IncidentBundle) -> TriageReport:
        audit: list[AuditEvent] = [AuditEvent("validate_input", "passed", f"{bundle.incident_id} for {bundle.service}")]
        findings, evidence = run_detectors(bundle, self._detectors)
        audit.append(AuditEvent("collect_evidence", "passed", f"{len(evidence)} evidence records retained"))
        audit.append(AuditEvent("rank_hypotheses", "passed", f"{len(findings)} findings ranked by severity and confidence"))

        high_confidence_high = [f for f in findings if f.severity in {"critical", "high"} and f.confidence >= self._block_confidence]
        if any(f.severity == "critical" for f in findings):
            risk, decision = "CRITICAL", "BLOCK_DEPLOYMENT"
        elif len(high_confidence_high) >= 1:
            risk, decision = "HIGH", "BLOCK_DEPLOYMENT"
        elif findings:
            risk, decision = "MEDIUM", "PROCEED_WITH_MONITORING"
        else:
            risk, decision = "LOW", "NO_ACTION_REQUIRED"
        audit.append(AuditEvent("safety_gate", "passed", f"{decision} at {risk} risk"))

        actions = self._actions(findings, decision)
        audit.append(AuditEvent("render_report", "ready", f"{len(actions)} recommended actions"))
        return TriageReport(
            incident_id=bundle.incident_id,
            service=bundle.service,
            decision=decision,
            risk=risk,
            findings=findings,
            actions=actions,
            evidence=evidence,
            audit_trail=tuple(audit),
            generated_at=datetime.now(timezone.utc),
        )

    @staticmethod
    def _actions(findings: Iterable[Finding], decision: str) -> tuple[Action, ...]:
        actions: list[Action] = []
        if decision == "BLOCK_DEPLOYMENT":
            actions.append(Action(1, "Pause the active rollout", "Prevent additional traffic from reaching the suspected change while evidence is collected.", True))
        for finding in findings:
            actions.append(Action(len(actions) + 1, finding.recommendation, f"Triggered by {finding.finding_id} at {finding.confidence:.0%} confidence.", True))
        if not actions:
            actions.append(Action(1, "Continue normal monitoring", "No detector crossed an incident threshold.", True))
        return tuple(actions)
