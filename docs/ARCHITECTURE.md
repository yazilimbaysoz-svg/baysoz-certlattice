# Architecture — Baysöz Labs <baysozlabs@proton.me>

## Purpose

`baysoz-certlattice` is a deterministic offline oracle for cert-manager renewal and ACME solver configuration. It is designed by Baysöz Labs <baysozlabs@proton.me> to fail CI before unsafe certificate policy reaches a Kubernetes cluster.

## System shape

```text
local manifests (YAML/JSON)
        |
        v
model.py: bounded Resource ingestion
        |
        +--> durations.py: Go duration -> seconds
        +--> cron.py: five-field cron + IANA timezone -> UTC start times
        |
        v
analyze.py: 30 rules over Certificates and Issuers
        |
        v
report.py: text / JSON / SARIF 2.1.0
        |
        v
cli.py: gate exit code 0/1/2
```

## Data contracts

- `Resource`: immutable record of `kind`, `apiVersion`, name, namespace, spec, status, metadata and source path.
- `Finding`: immutable record with rule ID, severity, message, resource identity, source, JSON-like path, evidence and a SHA-256 fingerprint prefix.
- `AnalysisOptions`: controller capabilities (`ari_enabled`, `pq_enabled`) that change rule applicability without changing rule IDs.
- `WindowConfig`: parsed cron expression, IANA zone, window duration and original text.

## Ingestion

`load_resources` walks explicit files or directories, accepts `.yaml`, `.yml` and `.json`, deduplicates resolved paths, caps input at 500 files and 5 MiB per file, and parses YAML only with `safe_load_all`. Parse problems become `INPUT-WARNING` messages on stderr and never abort unrelated resources. Every decoded object with a non-empty `kind` becomes a `Resource`; unknown kinds are retained harmlessly for future rules.

## Duration model

`parse_go_duration` accepts concatenated numeric units (`ns`, `us`, `µs`, `ms`, `s`, `m`, `h`) and non-negative numbers. It rejects arbitrary text and negative values. The analyzer treats missing `duration` as 90 days, enforces a one-hour minimum, and derives the effective renewal buffer from `renewBefore`, `renewBeforePercentage`, or the default two-thirds rule.

## Cron model

`parse_cron` implements minute, hour, day-of-month, month and day-of-week fields with lists, ranges and steps. Month and weekday names are accepted. Standard cron day semantics are preserved: if both day fields are restricted, either may match; if one is wildcard, only the other constrains the schedule.

`iter_window_starts_iter` expands candidate wall-clock moments in the configured IANA timezone, converts them to UTC, and skips nonexistent or ambiguous local times caused by DST transitions. The scan is bounded to 3,660 days so hostile cron cannot exhaust runner resources.

## Renewal feasibility

For each Certificate with `spec.renewal.policy: RenewBefore`, the engine computes the desired renewal time from actual `status.notBefore`/`notAfter` when present, otherwise from a fixed synthetic anchor and the declared duration. A window is feasible only when a cron start occurs between the desired renewal time and `notAfter` and the open interval reaches the desired time. This directly models the failure in cert-manager issue #9146 without contacting admission webhooks.

## ARI model

The engine reads `status.acme.ari`:

- `suggestedWindow.start/end` are compared with configured renewal windows for interval intersection. No intersection yields CERT017, matching issue #9639.
- `certID` is required when `status.revision > 1`; absence yields CERT018, matching the stale-window loop in issue #8993.
- A suggested window spanning `notBefore` yields CERT019, representing CA backdating that defeats the prior-revision guard.
- `nextCheck` later than the suggested window end yields CERT020.
- `IncorrectIssuer` conditions combined with ARI state yield CERT021, matching the cross-CA `replaces` failure in issue #9074.

## Solver model

ACME solvers are analyzed at the Issuer level. HTTP-01 solvers with equal ingress class and overlapping domain selectors shadow one another; DNS-01 solvers with the same provider and overlapping domains do the same. A solver without a challenge provider, an HTTP-01 ingress name without a class, or an empty DNS-01 provider yields CERT024. Wildcard names require a DNS-01 solver covering the wildcard base domain. EAB and key policy checks are performed in the same pass.

## Reporting

Text output is stable and human-readable. JSON output is suitable for custom pipelines. SARIF 2.1.0 output publishes all 30 rules in `tool.driver.rules`, one result per finding, physical and logical locations, partial fingerprints and vendor attribution. Severity mapping is `error` to SARIF `error` and `warning` to SARIF `warning`.

## Determinism

No wall-clock time, randomness, network state, host-specific ordering or model inference enters analysis. Findings are sorted by severity rank, rule ID, source, namespace, name, path and fingerprint. Identical inputs always produce byte-identical reports.

## Extension points

New rules are added to `catalog.RULES` and implemented in a focused `_check_*` function in `analyze.py`. New renderers consume the immutable `Finding` stream. No renderer needs knowledge of rule internals.

## Attribution

Architecture and implementation: Baysöz Labs <baysozlabs@proton.me>.
