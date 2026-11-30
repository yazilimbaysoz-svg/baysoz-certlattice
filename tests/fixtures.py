"""Baysöz Labs <baysozlabs@proton.me> — shared adversarial fixtures."""

from __future__ import annotations

from typing import Any

import yaml


def manifest(
    kind: str,
    name: str,
    spec: dict[str, Any],
    status: dict[str, Any] | None = None,
    namespace: str = "default",
) -> str:
    """Render one deterministic Kubernetes manifest."""
    obj: dict[str, Any] = {
        "apiVersion": "cert-manager.io/v1",
        "kind": kind,
        "metadata": {"name": name, "namespace": namespace},
        "spec": spec,
    }
    if status is not None:
        obj["status"] = status
    return yaml.safe_dump(obj, sort_keys=False)


def documents(*parts: str) -> str:
    """Join YAML documents with explicit separators."""
    return "\n---\n".join(parts)


def certificate(
    name: str = "edge-tls",
    dns_names: list[str] | None = None,
    secret_name: str | None = None,
    issuer_name: str = "acme",
    issuer_kind: str = "ClusterIssuer",
    namespace: str = "default",
    spec_extra: dict[str, Any] | None = None,
    status: dict[str, Any] | None = None,
) -> str:
    """Render a valid baseline Certificate with optional adversarial changes."""
    spec: dict[str, Any] = {
        "secretName": secret_name or f"{name}-tls",
        "dnsNames": dns_names if dns_names is not None else ["edge.example.com"],
        "issuerRef": {
            "name": issuer_name,
            "kind": issuer_kind,
            "group": "cert-manager.io",
        },
        "duration": "2160h",
        "renewBefore": "360h",
    }
    if spec_extra:
        spec.update(spec_extra)
    return manifest(
        "Certificate", name, spec, status=status, namespace=namespace
    )


def cluster_issuer(
    name: str = "acme",
    solvers: list[dict[str, Any]] | None = None,
    acme_extra: dict[str, Any] | None = None,
) -> str:
    """Render a ClusterIssuer with optional ACME solver definitions."""
    acme: dict[str, Any] = {
        "email": "platform@example.com",
        "privateKeySecretRef": {"name": "acme-account"},
        "solvers": solvers or [
            {"dns01": {"cloudflare": {"domains": ["example.com"]}}}
        ],
    }
    if acme_extra:
        acme.update(acme_extra)
    return manifest("ClusterIssuer", name, {"acme": acme}, namespace="")


def rule_ids(findings: list[Any]) -> list[str]:
    """Extract stable rule identifiers from findings."""
    return sorted({item.rule_id for item in findings})
