import unittest
from pathlib import Path

from incidentlens.agent import IncidentAgent
from incidentlens.loader import load_bundle
from incidentlens.report import render_json, render_markdown


class AgentIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = Path(__file__).parents[1] / "examples" / "incident_bundle.json"
        cls.report = IncidentAgent().analyze(load_bundle(path))

    def test_demo_blocks_deployment_with_ranked_findings(self):
        self.assertEqual(self.report.decision, "BLOCK_DEPLOYMENT")
        self.assertEqual(self.report.risk, "HIGH")
        self.assertGreaterEqual(len(self.report.findings), 4)
        self.assertEqual(self.report.findings[0].finding_id, "F-LATENCY-REGRESSION")

    def test_every_finding_cites_existing_evidence(self):
        evidence_ids = {item.evidence_id for item in self.report.evidence}
        for finding in self.report.findings:
            self.assertTrue(finding.evidence_ids)
            self.assertTrue(set(finding.evidence_ids).issubset(evidence_ids))

    def test_renderers_are_parseable_and_include_audit(self):
        json_report = render_json(self.report)
        markdown = render_markdown(self.report)
        self.assertIn('"decision": "BLOCK_DEPLOYMENT"', json_report)
        self.assertIn("## Audit trail", markdown)
        self.assertIn("`LOG-001`", markdown)

    def test_empty_bundle_has_safe_no_action_decision(self):
        from incidentlens.models import IncidentBundle, parse_timestamp

        bundle = IncidentBundle("empty", "catalog", parse_timestamp("2026-04-12T10:00:00Z"))
        report = IncidentAgent().analyze(bundle)
        self.assertEqual(report.decision, "NO_ACTION_REQUIRED")
        self.assertEqual(report.risk, "LOW")

    def test_confidence_is_bounded(self):
        for finding in self.report.findings:
            self.assertGreaterEqual(finding.confidence, 0.0)
            self.assertLessEqual(finding.confidence, 1.0)
