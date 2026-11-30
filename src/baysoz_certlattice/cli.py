"""Baysöz Labs <baysozlabs@proton.me> — production command-line interface."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .analyze import AnalysisOptions, analyze
from .catalog import RULES
from .model import load_resources
from .report import render_json, render_sarif, render_text
from .version import PROJECT, REPOSITORY, VENDOR, __version__

_EPILOG = (
    f"{VENDOR} | Offline cert-manager renewal and ACME conformance oracle. "
    f"Project home: {REPOSITORY}"
)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROJECT,
        description=(
            "Offline cert-manager renewal-window, ARI and ACME solver "
            "conformance oracle with deterministic SARIF gates."
        ),
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"{PROJECT} {__version__} — {VENDOR}",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    check = subparsers.add_parser(
        "check",
        help="analyze Kubernetes manifests",
        description=f"Analyze manifests. {VENDOR}",
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    check.add_argument("paths", nargs="+", type=Path, help="YAML/JSON files or directories")
    check.add_argument(
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        help="report format (default: text)",
    )
    check.add_argument(
        "--fail-on",
        choices=("error", "warning", "none"),
        default="error",
        help="minimum severity that fails the gate (default: error)",
    )
    check.add_argument(
        "--no-ari",
        dest="ari_enabled",
        action="store_false",
        default=True,
        help="controller has ACMEUseARI disabled",
    )
    check.add_argument(
        "--pq-enabled",
        action="store_true",
        help="controller has the ML-DSA feature gate enabled",
    )

    rules = subparsers.add_parser(
        "rules",
        help="list all published rules",
        description=f"Published rules. {VENDOR}",
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    rules.add_argument("--format", choices=("text", "json"), default="text")

    explain = subparsers.add_parser(
        "explain",
        help="explain one rule",
        description=f"Rule explanation. {VENDOR}",
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    explain.add_argument("rule_id", help="rule identifier such as CERT016")
    explain.add_argument("--format", choices=("text", "json"), default="text")
    return parser


def _gate(findings: list[object], fail_on: str) -> tuple[str, int]:
    severities = {getattr(item, "severity", "") for item in findings}
    if fail_on == "none":
        return "PASS", 0
    if fail_on == "error" and "error" in severities:
        return "FAIL", 1
    if fail_on == "warning" and ({"error", "warning"} & severities):
        return "FAIL", 1
    return "PASS", 0


def _print_rules(format_name: str) -> int:
    if format_name == "json":
        import json

        payload = {
            "vendor": VENDOR,
            "rules": [
                {
                    "id": rule.rule_id,
                    "title": rule.title,
                    "severity": rule.severity,
                    "rationale": rule.rationale,
                    "remediation": rule.remediation,
                    "references": list(rule.references),
                }
                for rule in RULES.values()
            ],
        }
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0
    print(f"{VENDOR} — {PROJECT} {__version__} rule catalog")
    for rule in RULES.values():
        print(f"{rule.rule_id} [{rule.severity}] {rule.title}")
        print(f"  {rule.rationale}")
        print(f"  Fix: {rule.remediation}")
        for reference in rule.references:
            print(f"  Ref: {reference}")
    print(f"Total: {len(RULES)} rules. {VENDOR}")
    return 0


def _print_explanation(rule_id: str, format_name: str) -> int:
    rule = RULES.get(rule_id.upper())
    if rule is None:
        print(f"unknown rule: {rule_id}", file=sys.stderr)
        return 2
    if format_name == "json":
        import json

        payload = {
            "vendor": VENDOR,
            "id": rule.rule_id,
            "title": rule.title,
            "severity": rule.severity,
            "rationale": rule.rationale,
            "remediation": rule.remediation,
            "references": list(rule.references),
        }
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0
    print(f"{rule.rule_id} [{rule.severity}] {rule.title} — {VENDOR}")
    print(rule.rationale)
    print(f"Remediation: {rule.remediation}")
    for reference in rule.references:
        print(f"Reference: {reference}")
    return 0


def main(argv: list[str] | None = None) -> int:
    """CLI entry point returning a deterministic process exit code."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "rules":
        return _print_rules(args.format)
    if args.command == "explain":
        return _print_explanation(args.rule_id, args.format)
    try:
        resources, warnings = load_resources(args.paths)
    except ValueError as exc:
        print(f"input rejected: {exc}", file=sys.stderr)
        return 2
    options = AnalysisOptions(ari_enabled=args.ari_enabled, pq_enabled=args.pq_enabled)
    findings = analyze(resources, options)
    gate, code = _gate(findings, args.fail_on)
    for warning in warnings:
        print(f"INPUT-WARNING {warning}", file=sys.stderr)
    if args.format == "json":
        print(render_json(findings, len(resources), gate), end="")
    elif args.format == "sarif":
        print(render_sarif(findings, len(resources), gate), end="")
    else:
        print(render_text(findings, len(resources), gate), end="")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
