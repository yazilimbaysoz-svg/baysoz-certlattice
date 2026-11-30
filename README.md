# baysoz-certlattice

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-certlattice/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-certlattice/actions/workflows/ci.yml)
[![Python 3.13+](https://img.shields.io/badge/python-3.13%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Vendor](https://img.shields.io/badge/vendor-Bays%C3%B6z%20Labs-orange.svg)](https://github.com/yazilimbaysoz-svg)

**Baysöz Labs <baysozlabs@proton.me>** — offline cert-manager renewal-window, ACME Renewal Information (ARI) and ACME solver conformance oracle with deterministic SARIF CI gates.

`baysoz-certlattice` reads Kubernetes manifests from disk and proves that certificate renewal policies are satisfiable before they reach a cluster. It models Go durations, five-field cron windows, IANA timezones, ARI suggested windows, stale `certID` state, backdating loops, issuer migration hazards, solver shadowing and post-quantum key gates. No cluster, network, CA, container runtime or local LLM is required.

## Why it exists

cert-manager 1.21 introduced `spec.renewal.windows` and ARI. Live upstream reports show that admission accepts renewal windows that can never be satisfied (#9146), ARI suggestions can silently override maintenance windows (#9639), stale ARI windows can drive duplicate issuance until CA rate limits (#8993), and ML-DSA issuance can be cancelled by a feature-gate guard (#9638). This tool turns those classes of failure into deterministic CI gates.

## Install

```bash
uv venv
uv pip install -e .
uv run baysoz-certlattice --version
uv run baysoz-certlattice check ./manifests --format sarif
```

Python 3.13+ is required. The only runtime dependency is PyYAML.

## CLI surface

```text
baysoz-certlattice check PATH... [--format text|json|sarif] [--fail-on error|warning|none]
baysoz-certlattice check PATH... [--no-ari] [--pq-enabled]
baysoz-certlattice rules [--format text|json]
baysoz-certlattice explain CERT016 [--format text|json]
baysoz-certlattice --version
```

Exit codes: `0` gate passed, `1` gate failed, `2` invalid input or unknown rule.

## Real CLI output

```text
$ uv run baysoz-certlattice --version
baysoz-certlattice 1.0.0 — Baysöz Labs <baysozlabs@proton.me>

$ uv run baysoz-certlattice check /tmp/opencode/certlattice-tribunal/adversarial.yaml
Baysöz Labs <baysozlabs@proton.me> — baysoz-certlattice 1.0.0
Resources scanned: 2
ERROR   CERT016 Certificate/payments/edge-tls
        source: /tmp/opencode/certlattice-tribunal/adversarial.yaml/spec/renewal/windows
        message: no renewal window can be satisfied between renewal time and expiry
        evidence: desiredRenewalTime=2026-11-30T00:55:00+00:00, notAfter=2026-11-30T01:00:00+00:00, windows=1
ERROR   CERT018 Certificate/payments/edge-tls
        source: /tmp/opencode/certlattice-tribunal/adversarial.yaml/status/acme/ari/certID
        message: renewed certificate has stale ARI status without certID
        evidence: revision=2
ERROR   CERT019 Certificate/payments/edge-tls
        source: /tmp/opencode/certlattice-tribunal/adversarial.yaml/status/acme/ari/suggestedWindow
        message: ARI window spans the backdated notBefore, allowing immediate reissue
        evidence: end=2026-11-30T00:30:00+00:00, notBefore=2026-11-30T00:00:00+00:00, start=2026-11-29T23:00:00+00:00
ERROR   CERT027 Certificate/payments/edge-tls
        source: /tmp/opencode/certlattice-tribunal/adversarial.yaml/spec/privateKey/algorithm
        message: post-quantum algorithm ML-DSA-65 requires an enabled feature gate
        evidence: algorithm=ML-DSA-65
WARNING CERT020 Certificate/payments/edge-tls
        source: /tmp/opencode/certlattice-tribunal/adversarial.yaml/status/acme/ari/nextCheck
        message: ARI nextCheck is after the suggested window has closed
        evidence: nextCheck=2026-11-30T06:00:00+00:00, windowEnd=2026-11-30T00:30:00+00:00
WARNING CERT023 ClusterIssuer/default/acme
        source: /tmp/opencode/certlattice-tribunal/adversarial.yaml/spec/acme/solvers/1
        message: DNS-01 solvers share provider and overlapping domains
        evidence: first=0, provider=cloudflare, second=1
Summary: 4 error(s), 2 warning(s). Gate: FAIL
```

## Architecture

1. `model.py` — bounded, safe YAML/JSON ingestion into immutable `Resource` records.
2. `durations.py` — exact Kubernetes/Go duration parsing.
3. `cron.py` — dependency-free five-field cron evaluator with IANA timezone handling and DST skip detection.
4. `catalog.py` — 30 published rules with severity, rationale, remediation and upstream references.
5. `analyze.py` — deterministic renewal feasibility, ARI intersection, solver shadowing and key-policy analysis.
6. `report.py` — text, JSON and SARIF 2.1.0 renderers with stable fingerprints.
7. `cli.py` — production entry point with `check`, `rules` and `explain`.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/MARKET_RESEARCH.md](docs/MARKET_RESEARCH.md), [PLAN.md](PLAN.md) and [SECURITY.md](SECURITY.md).

## Library use

```python
from baysoz_certlattice import AnalysisOptions, analyze_text

findings = analyze_text(manifest_yaml, options=AnalysisOptions(ari_enabled=True))
assert all(finding.fingerprint for finding in findings)
```

## Quality gates

```bash
uv venv && uv pip install -e . && uv pip install pytest
uv run pytest -q
ruff check --select E,F,W,S,B .
semgrep --config p/default --error .
```

## Attribution

Baysöz Labs <baysozlabs@proton.me> — built for the DevOps Platform practice. Licensed under the MIT License.
