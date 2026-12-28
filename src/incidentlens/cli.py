"""Command-line entry point for IncidentLens."""

from __future__ import annotations

import argparse
import importlib.resources
import sys
from pathlib import Path

from .agent import IncidentAgent
from .loader import load_bundle
from .report import render_json, render_markdown


def _analyze(bundle_path: str, markdown_path: str, json_path: str) -> int:
    bundle = load_bundle(bundle_path)
    report = IncidentAgent().analyze(bundle)
    markdown_file = Path(markdown_path)
    json_file = Path(json_path)
    markdown_file.parent.mkdir(parents=True, exist_ok=True)
    json_file.parent.mkdir(parents=True, exist_ok=True)
    markdown_file.write_text(render_markdown(report), encoding="utf-8")
    json_file.write_text(render_json(report), encoding="utf-8")
    print(f"Decision: {report.decision}")
    print(f"Risk: {report.risk}")
    print(f"Findings: {len(report.findings)}")
    print(f"Markdown report: {markdown_path}")
    print(f"JSON report: {json_path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="incidentlens", description="Evidence-first production incident response agent")
    parser.add_argument("--version", action="version", version="IncidentLens 0.1.0")
    subparsers = parser.add_subparsers(dest="command", required=True)
    analyze = subparsers.add_parser("analyze", help="analyze a JSON incident bundle")
    analyze.add_argument("bundle", help="path to the incident bundle JSON")
    analyze.add_argument("--out", default="incident-report.md", help="Markdown report path")
    analyze.add_argument("--json-out", default="incident-report.json", help="JSON report path")
    subparsers.add_parser("demo", help="analyze the bundled sample incident")
    subparsers.add_parser("doctor", help="check the local installation")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "doctor":
        print("IncidentLens installation is healthy")
        return 0
    try:
        if args.command == "demo":
            root = Path(__file__).resolve().parents[2]
            bundle = root / "examples" / "incident_bundle.json"
            if bundle.exists():
                return _analyze(str(bundle), "demo-report.md", "demo-report.json")
            with importlib.resources.as_file(importlib.resources.files("incidentlens").joinpath("data/demo_bundle.json")) as packaged_bundle:
                return _analyze(str(packaged_bundle), "demo-report.md", "demo-report.json")
        return _analyze(args.bundle, args.out, args.json_out)
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
