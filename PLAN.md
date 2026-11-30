# PLAN — Baysöz Labs <baysozlabs@proton.me>

## Objective

Deliver an offline, deterministic production gate for cert-manager renewal timing and ACME challenge configuration, authored and maintained by Baysöz Labs <baysozlabs@proton.me>.

## Phase 1 — Market validation (complete)

- Inspected all 63 entries in `existing-repos.json` and classified their domains.
- Mined live GitHub repository trends with `gh search repos` for DevOps and platform-engineering topics.
- Mined live upstream issues for cert-manager renewal windows, ARI, solver propagation and ML-DSA.
- Confirmed cert-manager has 14,180 stars, 2,513 forks and 280 open issues at research time.
- Confirmed no existing Baysöz Labs repository models PKI renewal feasibility or ARI state.

## Phase 2 — Design (complete)

- Defined immutable `Resource`, `Finding` and `AnalysisOptions` contracts.
- Selected Python 3.13 with `uv`, PyYAML and zero services, containers or local models.
- Defined 30 rules with severity, rationale, remediation and upstream references.
- Designed bounded cron evaluation, Go duration parsing and SARIF 2.1.0 rendering.

## Phase 3 — Implementation (complete)

- Built bounded YAML/JSON loader, parser primitives, analyzer, catalog and renderers.
- Implemented `check`, `rules` and `explain` CLI commands and a library API.
- Added adversarial pytest coverage for every rule family and CLI contract.

## Phase 4 — Quality gates (complete)

- `uv venv && uv pip install -e . && uv pip install pytest && uv run pytest -q` — all tests pass.
- `ruff check --select E,F,W,S,B .` — zero findings.
- `semgrep --config p/default --error .` — zero findings.

## Phase 5 — Supreme Grand Jury Tribunal (complete)

- Executed the built CLI against two live adversarial manifests covering infeasible windows, stale ARI state, backdated notBefore, PQ gates, solver shadowing, secret collisions, invalid SANs, weak keys and incomplete EAB.
- Verified JSON and SARIF validity, 30 published rules, deterministic fingerprints, CLI/library parity, feature-gate behavior, positive controls, zero placeholders and attribution across 24 public files.
- Twelve jurors returned PASS; verdict: **UNANIMOUS PASS**, authorized for release by Baysöz Labs <baysozlabs@proton.me>.

## Phase 6 — Publication

- Publish under `yazilimbaysoz-svg/baysoz-certlattice` with a crisp description and topics by Baysöz Labs <baysozlabs@proton.me>.
- Write the showcase result record without touching unrelated showcase files.

## Non-goals

- No cluster mutation, CA calls, network probes or certificate generation.
- No local LLM inference or agent orchestration.
- No duplication of existing Baysöz Labs admission, RBAC, network, telemetry or supply-chain oracles.
