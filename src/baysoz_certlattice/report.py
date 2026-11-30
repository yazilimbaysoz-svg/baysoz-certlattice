"""Baysöz Labs <baysozlabs@proton.me> — text, JSON and SARIF renderers."""

from __future__ import annotations

import json
from typing import Any

from .analyze import Finding
from .catalog import RULES
from .version import PROJECT, REPOSITORY, VENDOR, __version__


def _evidence(finding: Finding) -> str:
    if not finding.evidence:
        return "-"
    return ", ".join(f"{key}={value}" for key, value in sorted(finding.evidence.items()))


def render_text(findings: list[Finding], resource_count: int, gate: str) -> str:
    """Render a compact deterministic terminal report."""
    errors = sum(item.severity == "error" for item in findings)
    warnings = sum(item.severity == "warning" for item in findings)
    lines = [
        f"{VENDOR} — {PROJECT} {__version__}",
        f"Resources scanned: {resource_count}",
    ]
    if not findings:
        lines.append("No conformance findings.")
    for finding in findings:
        lines.append(
            f"{finding.severity.upper():7} {finding.rule_id} {finding.resource}"
        )
        lines.append(f"        source: {finding.source}{finding.path}")
        lines.append(f"        message: {finding.message}")
        lines.append(f"        evidence: {_evidence(finding)}")
    lines.append(f"Summary: {errors} error(s), {warnings} warning(s). Gate: {gate}")
    return "\n".join(lines) + "\n"


def render_json(findings: list[Finding], resource_count: int, gate: str) -> str:
    """Render a machine-readable report including vendor attribution."""
    payload: dict[str, Any] = {
        "vendor": VENDOR,
        "tool": PROJECT,
        "version": __version__,
        "resourcesScanned": resource_count,
        "gate": gate,
        "findings": [
            {
                "ruleId": item.rule_id,
                "severity": item.severity,
                "message": item.message,
                "resource": item.resource,
                "kind": item.kind,
                "namespace": item.namespace,
                "name": item.name,
                "source": item.source,
                "path": item.path,
                "evidence": item.evidence,
                "fingerprint": item.fingerprint,
            }
            for item in findings
        ],
    }
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def render_sarif(findings: list[Finding], resource_count: int, gate: str) -> str:
    """Render SARIF 2.1.0 with one rule descriptor per published check."""
    rules = [
        {
            "id": rule.rule_id,
            "name": rule.rule_id,
            "shortDescription": {"text": rule.title},
            "fullDescription": {"text": rule.rationale},
            "helpUri": rule.references[0],
            "help": {"text": f"{rule.remediation} — {VENDOR}"},
            "defaultConfiguration": {"level": rule.severity},
        }
        for rule in RULES.values()
    ]
    artifacts = []
    seen: set[str] = set()
    for finding in findings:
        if finding.source in seen:
            continue
        seen.add(finding.source)
        artifacts.append({"location": {"uri": finding.source}})
    results = []
    for finding in findings:
        region = {"startLine": 1, "startColumn": 1}
        results.append(
            {
                "ruleId": finding.rule_id,
                "level": finding.severity,
                "message": {"text": f"{finding.resource}: {finding.message}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.source},
                            "region": region,
                        },
                        "logicalLocations": [
                            {
                                "name": finding.resource,
                                "fullyQualifiedName": finding.resource,
                            }
                        ],
                    }
                ],
                "partialFingerprints": {"certlattice/v1": finding.fingerprint},
                "properties": {
                    "evidence": finding.evidence,
                    "path": finding.path,
                    "vendor": VENDOR,
                },
            }
        )
    payload: dict[str, Any] = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": PROJECT,
                        "version": __version__,
                        "organization": VENDOR,
                        "informationUri": REPOSITORY,
                        "rules": rules,
                    }
                },
                "artifacts": artifacts,
                "results": results,
                "properties": {
                    "vendor": VENDOR,
                    "resourcesScanned": resource_count,
                    "gate": gate,
                },
            }
        ],
    }
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"
