"""Stable Markdown and JSON renderers for triage reports."""

from __future__ import annotations

import json
from dataclasses import asdict

from .models import TriageReport


def _jsonable(report: TriageReport) -> dict:
    data = asdict(report)
    data["generated_at"] = report.generated_at.isoformat()
    for item in data["evidence"]:
        if item["observed_at"]:
            item["observed_at"] = item["observed_at"].isoformat()
    return data


def render_json(report: TriageReport) -> str:
    return json.dumps(_jsonable(report), indent=2, ensure_ascii=False) + "\n"


def render_markdown(report: TriageReport) -> str:
    lines = [
        f"# IncidentLens triage report: {report.incident_id}",
        "",
        f"- **Service:** `{report.service}`",
        f"- **Decision:** **{report.decision}**",
        f"- **Risk:** **{report.risk}**",
        f"- **Generated:** `{report.generated_at.isoformat()}`",
        "",
        "## Ranked hypotheses",
        "",
    ]
    if not report.findings:
        lines.append("No detector crossed a configured threshold.")
    for index, finding in enumerate(report.findings, start=1):
        evidence = ", ".join(f"`{item}`" for item in finding.evidence_ids)
        lines.extend([
            f"### {index}. {finding.title}",
            "",
            f"**{finding.severity.upper()}** · confidence **{finding.confidence:.0%}** · detector `{finding.detector}`",
            "",
            finding.summary,
            "",
            f"- Evidence: {evidence}",
            f"- Threshold: {finding.threshold}",
            f"- Recommended response: {finding.recommendation}",
            "",
        ])
    lines.extend(["## Recommended actions", ""])
    for action in report.actions:
        reversible = "reversible" if action.reversible else "irreversible"
        lines.append(f"{action.priority}. **{action.title}** ({reversible}) — {action.rationale}")
    lines.extend(["", "## Audit trail", "", "| Step | Status | Detail |", "|---|---|---|"])
    for event in report.audit_trail:
        lines.append(f"| `{event.step}` | {event.status} | {event.detail} |")
    lines.extend(["", "## Evidence index", "", "| ID | Kind | Source | Summary |", "|---|---|---|---|"])
    for item in report.evidence:
        summary = item.summary.replace("|", "\\|")
        lines.append(f"| `{item.evidence_id}` | {item.kind} | `{item.source}` | {summary} |")
    lines.append("")
    return "\n".join(lines)
