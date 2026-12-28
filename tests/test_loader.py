import json
import tempfile
import unittest
from pathlib import Path

from incidentlens.loader import load_bundle, redact


class LoaderTests(unittest.TestCase):
    def test_loads_and_assigns_stable_evidence_ids(self):
        bundle = load_bundle(Path(__file__).parents[1] / "examples" / "incident_bundle.json")
        self.assertEqual(bundle.incident_id, "inc-2026-041")
        self.assertEqual(bundle.logs[0].evidence_id, "LOG-001")
        self.assertEqual(bundle.metrics[-1].evidence_id, "METRIC-004")
        self.assertEqual(bundle.deployments[0].evidence_id, "DEPLOY-001")

    def test_redacts_common_secrets(self):
        text = "Bearer abc.def password=super-secret card 4111111111111111"
        clean = redact(text)
        self.assertNotIn("abc.def", clean)
        self.assertNotIn("super-secret", clean)
        self.assertNotIn("4111111111111111", clean)

    def test_redacts_nested_context_values(self):
        payload = {
            "incident_id": "x",
            "service": "svc",
            "started_at": "2026-04-12T10:00:00Z",
            "context": {"nested": ["api_key=hidden-value"]},
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "context.json"
            path.write_text(json.dumps(payload), encoding="utf-8")
            bundle = load_bundle(path)
            self.assertEqual(bundle.context["nested"][0], "api_key=[REDACTED]")

    def test_rejects_invalid_metric(self):
        payload = {
            "incident_id": "x",
            "service": "svc",
            "started_at": "2026-04-12T10:00:00Z",
            "metrics": [{"timestamp": "2026-04-12T10:00:00Z", "name": "x", "value": "bad"}],
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.json"
            path.write_text(json.dumps(payload), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_bundle(path)

    def test_rejects_negative_or_unknown_metric_window(self):
        base = {
            "incident_id": "x",
            "service": "svc",
            "started_at": "2026-04-12T10:00:00Z",
        }
        cases = [
            {"timestamp": "2026-04-12T10:00:00Z", "name": "x", "value": -1},
            {"timestamp": "2026-04-12T10:00:00Z", "name": "x", "value": 1, "window": "future"},
        ]
        with tempfile.TemporaryDirectory() as directory:
            for index, metric in enumerate(cases):
                path = Path(directory) / f"bad-{index}.json"
                path.write_text(json.dumps({**base, "metrics": [metric]}), encoding="utf-8")
                with self.assertRaises(ValueError):
                    load_bundle(path)
