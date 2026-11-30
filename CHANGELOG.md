# Baysöz Labs <baysozlabs@proton.me> — release history

## 1.0.0 — 2026-11-30

Initial production release by Baysöz Labs <baysozlabs@proton.me>.

### Added

- Offline ingestion of cert-manager Certificate, Issuer and ClusterIssuer manifests from YAML/JSON files and directories.
- 30 deterministic rules covering issuer resolution, Secret collisions, SAN validity, Go durations, renewal buffers, renewal policies, cron feasibility, IANA timezones, ARI consistency, backdating loops, solver shadowing, EAB completeness, key algorithms and keystore passwords.
- Bounded five-field cron evaluator with DST skip detection and no third-party scheduler dependency.
- ARI intersection analysis against configured renewal windows, including `certID`, `nextCheck` and cross-CA migration evidence.
- Text, JSON and SARIF 2.1.0 reports with stable fingerprints and full rule metadata.
- `check`, `rules` and `explain` CLI commands plus a reusable Python library API.
- Python 3.13 CI with `uv`, Ruff (`E,F,W,S,B`), Semgrep `p/default` and adversarial pytest coverage.
