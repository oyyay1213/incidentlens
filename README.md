# IncidentLens

IncidentLens is an evidence-first production incident response agent. It reads a small incident bundle containing application logs, service metrics, and deployment events, then produces a traceable triage report with ranked hypotheses, supporting evidence, safe next actions, and a deployment decision.

The project is designed for an on-call workflow. A responder can run it against an exported incident bundle in seconds, inspect why each hypothesis was raised, and hand the Markdown report to an incident channel or postmortem. The default engine is deterministic, so the demo and CI work without an API key. A model adapter can be added later for richer narrative generation while the evidence and safety gates remain local and auditable.

## Why this project matters

During an incident, the expensive part is often correlation. Logs live in one system, metrics in another, and the deployment timeline is in a third. IncidentLens normalizes those signals, detects common failure patterns, and keeps every conclusion tied to evidence IDs. It helps an engineer answer three practical questions quickly:

- What changed around the time of the incident?
- Which failure mode best explains the observed signals?
- Is it safe to continue a rollout or should deployment be blocked?

## Architecture

```mermaid
flowchart LR
    A[Incident bundle JSON] --> B[Schema validation and secret redaction]
    B --> C[Analysis planner]
    C --> D[Local evidence detectors]
    D --> E[Hypothesis ranker]
    E --> F[Safety gate]
    F --> G[Markdown and JSON report]
    H[Optional model adapter] -. narrative only .-> E
```

The agent follows a fixed, inspectable loop. It validates input, executes a plan, records detector outputs in an audit trail, ranks hypotheses, applies a deployment safety gate, and renders the result. Detectors are small plugins with explicit thresholds, which makes the behavior easy to test and review.

## Quick start

Requires Python 3.11 or newer.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .
python -m incidentlens demo
```

The demo writes `demo-report.md` and `demo-report.json` in the current directory and prints the decision to the terminal.

Analyze your own bundle:

```powershell
python -m incidentlens analyze examples/incident_bundle.json --out report.md --json-out report.json
```

Run the test suite:

```powershell
python -m unittest discover -s tests -v
```

## Input contract

The input is a single JSON object. Timestamps must be ISO-8601 strings. `logs`, `metrics`, and `deployments` are arrays.

```json
{
  "incident_id": "inc-2026-041",
  "service": "checkout-api",
  "started_at": "2026-04-12T10:00:00Z",
  "logs": [
    {"timestamp": "2026-04-12T10:03:00Z", "level": "ERROR", "message": "payment provider timeout", "source": "checkout"}
  ],
  "metrics": [
    {"timestamp": "2026-04-12T10:03:00Z", "name": "http_5xx_rate", "value": 0.18, "window": "incident"},
    {"timestamp": "2026-04-12T09:55:00Z", "name": "http_5xx_rate", "value": 0.01, "window": "baseline"}
  ],
  "deployments": [
    {"timestamp": "2026-04-12T09:52:00Z", "version": "2026.04.12.3", "actor": "release-bot", "change_summary": "payment retry changes"}
  ]
}
```

## Example output

The bundled demo intentionally contains a release-correlated error spike, a latency regression, and dependency timeouts. A shortened report looks like this:

```text
Decision: BLOCK_DEPLOYMENT
Risk: HIGH

1. Checkout latency regressed from 210 ms to 980 ms (confidence 0.99)
   Evidence: METRIC-003, METRIC-001
2. Application failures increased during the incident (confidence 0.94)
   Evidence: LOG-001, LOG-002, LOG-004, METRIC-004, METRIC-002
3. A recent deployment is a likely incident trigger (confidence 0.86)
   Evidence: DEPLOY-001
```

The full generated report is reproducible from the sample bundle. No fabricated production data is included.

## Design decisions

**Evidence before prose.** Every finding has evidence IDs, a detector name, a threshold, and a confidence score. The Markdown renderer cannot cite an evidence ID that does not exist in the bundle.

**Safe by default.** The agent only recommends an action. It never restarts services, rolls back releases, or changes infrastructure. The deployment gate is explicit and testable.

**Deterministic core with an extension point.** Local detectors make the project useful in an offline environment. `ModelProvider` is a small interface for teams that want to add an LLM for summarization without allowing a model to invent evidence or bypass the safety gate.

Custom detectors can be injected without changing the orchestration or report format:

```python
from incidentlens import IncidentAgent

agent = IncidentAgent(detectors=(detect_error_spike, detect_schema_drift))
report = agent.analyze(bundle)
```

Each detector returns a finding and its evidence records. The safety gate still owns the deployment decision, so every detector participates in the same policy path.

**Small operational surface.** The project uses the Python standard library at runtime. This keeps installation simple for a shell, CI job, or incident bot.

## Resume-ready description

> Built IncidentLens, an evidence-first incident response Agent that correlates logs, metrics, and deployment events into auditable root-cause hypotheses. Implemented a typed analysis pipeline, pluggable detectors, confidence-based safety gates, deterministic offline execution, Markdown/JSON reporting, secret redaction, and automated tests.

## Repository layout

```text
src/incidentlens/
  agent.py       orchestration and safety gate
  detectors.py   evidence detectors and ranking
  loader.py      input validation and normalization
  models.py      typed domain objects
  report.py      Markdown and JSON rendering
  cli.py         command-line interface
examples/        reproducible incident bundle
schemas/         machine-readable input contract
tests/           unit and integration tests
```

## Limitations

The included detectors cover common patterns rather than every production failure mode. Thresholds are intentionally visible in code and should be tuned to a service's normal traffic. A real deployment should add authenticated exporters, retention controls, and a human approval step before any automated remediation.

## License

MIT
