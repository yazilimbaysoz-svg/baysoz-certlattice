# Security Policy — Baysöz Labs <baysozlabs@proton.me>

## Scope

This policy covers `baysoz-certlattice`, the offline cert-manager renewal conformance oracle maintained by Baysöz Labs <baysozlabs@proton.me>.

## Trust model

The CLI runs on a CI runner or an engineer workstation. It accepts local Kubernetes manifests and produces local reports. It never contacts a cluster, ACME server, CA, package index at runtime, or model endpoint. It does not execute manifests, shell expressions, cron commands or webhook providers.

## Defensive controls

- YAML is parsed only with `yaml.safe_load_all`; JSON is parsed with the standard library.
- Input is capped at 500 files and 5 MiB per file. Paths are resolved before reading.
- Cron evaluation is bounded to 3,660 days and enumerates a fixed set of integer fields.
- Timezones are resolved through the OS IANA database; invalid zones fail closed.
- Report fingerprints use SHA-256 and stable sorted evidence; no timestamps or random values enter results.
- Dependencies are limited to Python 3.13+ and PyYAML at runtime.
- CI enforces `ruff check --select E,F,W,S,B .` and `semgrep --config p/default --error .` with zero findings.

## Security properties

- No secret values are read from environment variables or cluster credentials.
- Manifest Secret references are treated as opaque names; no Secret content is required.
- Findings never embed private keys, passwords, tokens or certificate contents.
- SARIF output contains only resource identity, rule evidence and upstream documentation links.

## Reporting vulnerabilities

Report security issues privately to Baysöz Labs <baysozlabs@proton.me>. Include reproduction manifests, the command line used, and the affected version. Do not open a public issue for an unpatched vulnerability.

## Supported versions

Security fixes are released for the latest 1.x line by Baysöz Labs <baysozlabs@proton.me>.
