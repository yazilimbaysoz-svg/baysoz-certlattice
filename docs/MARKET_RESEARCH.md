# Market Research — Baysöz Labs <baysozlabs@proton.me>

## Method

Research was performed live on 2026-11-30 from the DevOps Platform practice at Baysöz Labs <baysozlabs@proton.me>.

1. Parsed all 63 projects in `/home/runner/work/_temp/existing-repos.json` and grouped them by problem domain.
2. Ran `gh search repos 'topic:devops created:>2025-01-01 stars:>1000' --sort stars`, `gh search repos 'topic:platform-engineering stars:>500' --sort stars`, and `gh search repos 'post-quantum OR pqc stars:>500' --sort stars` using the authenticated `yazilimbaysoz-svg` account.
3. Attempted `gh search issues` for cert-manager, SPIRE and Argo CD; the unauthenticated search API returned HTTP 403 rate limits after the initial repository queries. Live GitHub issue pages and web search were then used to inspect the same upstream trackers directly.
4. Fetched the live cert-manager repository metadata from the GitHub API and inspected open issue pages dated through 2026-11-26.

## Live trend signals

| Signal | Observation | Meaning |
| --- | --- | --- |
| `topic:devops`, created after 2025-01-01, >1000 stars | Dokploy 38,785; floci 32,213 (created 2026-02); Kestra 30,395; witr 23,507 (created 2025-12) | New DevOps tooling continues to reach very high star counts within months; developer infra is not a saturated commodity. |
| `topic:platform-engineering`, >500 stars | Unleash 14,350; Meshery 12,373; vCluster 11,414; OpenChoreo 1,938; formae 780 (created 2025-10) | Platform engineering demand has moved from list articles to concrete control planes and drift-aware IaC. |
| `post-quantum OR pqc`, >500 stars | hashsigs-rs 11,196; testssl.sh 9,288; xipki 611; oqs-provider 520; LUKSbox 766 (created 2026-05) | Post-quantum migration is active in 2026, but mostly at crypto primitive or endpoint level, not certificate lifecycle CI. |
| cert-manager API metadata | 14,180 stars, 2,513 forks, 280 open issues, Go, last pushed 2026-11-29 | A high-star production dependency with a large operational surface and active change rate. |
| Gateway API Inference Extension | 808 stars, 12 open issues with endpoint picker, TLS and readiness bugs | Kubernetes control-plane configs are still producing concrete correctness bugs in 2026. |

## Selected ecosystem: cert-manager renewal and ARI conformance

The selected problem is not a toy utility. It targets the intersection of PKI lifecycle, GitOps policy, CA rate limits and maintenance-window safety for a 14k-star Kubernetes dependency maintained by the CNCF ecosystem.

Live upstream evidence gathered during this research:

- [#9146](https://github.com/cert-manager/cert-manager/issues/9146) (2026-08-15): renewal windows that can never be satisfied pass admission; the Certificate remains `Ready=False` with `WindowError` while the trigger controller renews outside the configured windows.
- [#9639](https://github.com/cert-manager/cert-manager/issues/9639) (2026-11-22): an ARI suggested window that misses every user renewal window is reported only as a transient event; the Certificate remains `Ready=True` and renewal occurs outside maintenance windows.
- [#8993](https://github.com/cert-manager/cert-manager/issues/8993) (2026-07-09, escalated 2026-08-25): stale `status.acme.ari.suggestedWindow` after renewal caused five certificates to be issued in ten seconds, exhausting a CA duplicate-certificate allowance.
- [#8402](https://github.com/cert-manager/cert-manager/issues/8402) (2026-01-13): a CA issues all certificates with the same renewal hour, creating renewal herds at fleet scale.
- [#9513](https://github.com/cert-manager/cert-manager/issues/9513) (2026-10-23): ARI `replaces` rejection makes Orders fail permanently instead of retrying without `replaces`.
- [#9074](https://github.com/cert-manager/cert-manager/issues/9074) (2026-07-24): changing issuers while ARI is enabled sends a certID from a different CA and breaks issuance.
- [#9100](https://github.com/cert-manager/cert-manager/issues/9100) (2026-08-05): `windowDuration: 0s` can panic the controller.
- [#8929](https://github.com/cert-manager/cert-manager/issues/8929) (2026-06-22) and [#9638](https://github.com/cert-manager/cert-manager/issues/9638) (2026-11-22): ML-DSA certificate support and feature-gate cancellation are actively being planned and debugged for Go 1.27.
- [#9618](https://github.com/cert-manager/cert-manager/issues/9618) (2026-11-17) and [#9557](https://github.com/cert-manager/cert-manager/issues/9557) (2026-11-05): sub-hour lifetimes and `renewAfter` show that renewal timing semantics are still evolving.
- [#8733](https://github.com/cert-manager/cert-manager/issues/8733) (2026-04-18): solver ingress class annotation changes are not propagated to existing Certificates.

These are not hypotheticals. They show that configuration which passes Kubernetes admission can still produce outages, rate-limit exhaustion, silent policy violations or controller crashes. An offline oracle that proves schedule satisfiability before merge closes that gap.

## Why not another existing Baysöz Labs tool

The 63 existing projects cluster into these families:

- Request and protocol security: `baysoz-authcodegate` (OAuth/OIDC), `baysoz-josegate` (JOSE/JWT), `baysoz-passkeyproof` (WebAuthn), `baysoz-xswlattice` (SAML XMLDSig), `baysoz-desyncforge` (HTTP smuggling), `baysoz-ssrfcanon`.
- Kubernetes policy and topology: `baysoz-admissioncel`, `baysoz-rbacpaths`, `baysoz-netpol-oracle`, `baysoz-routegate`, `baysoz-disruption-oracle`, `baysoz-valuecontract`, `baysoz-unitsandbox`.
- Telemetry semantics: `baysoz-logcanon`, `baysoz-metriccanon`, `baysoz-tracecontinuity`, `baysoz-tailcanon`, `baysoz-cardinalis`, `baysoz-otelgate`, `baysoz-queryoracle`, `baysoz-rulegraph`, `baysoz-alertpath-oracle`, `baysoz-relabelproof`.
- Supply chain and runtime: `baysoz-provenancegate`, `baysoz-actionlock`, `baysoz-slopsquatgate`, `baysoz-indexproof`, `baysoz-archivebound`, `baysoz-runtimebound`, `baysoz-corelattice`, `baysoz-limitproof`.
- API and data contracts: `baysoz-contractlattice`, `baysoz-witlattice`, `baysoz-gqlcostgate`, `bolaforge`, `baysoz-pgddl-oracle`.
- Agent and platform config: `baysoz-mcpcontract`, `baysoz-skillbound`, `envpair`, `envlens`, `redos-lint`.

None of them models X.509 renewal timing, ACME ARI state, renewal-window feasibility, CA backdating loops, wildcard solver selection or ML-DSA issuance gates. `baysoz-certlattice` is adjacent to, but strictly non-redundant with, all 63.

## Why Python 3.13 with uv

- Python 3.13 is available in the runner and CI matrix and supports modern type syntax without compatibility shims.
- `uv` gives reproducible isolated environments and a single editable install path.
- PyYAML is the only runtime dependency; no service, database, container runtime, local model or network request is needed.
- The engine is pure computation over local manifests, which makes determinism and SARIF gating straightforward.

## Risks and mitigations

| Risk | Mitigation |
| --- | --- |
| cert-manager API changes quickly | Rules use documented fields; each rule carries upstream evidence; profile behavior is explicit through CLI options. |
| Cron/timezone complexity | Custom bounded parser, IANA zone validation and DST skip detection; unit tests cover steps, lists and invalid zones. |
| False positives from missing status | Missing timestamps fall back to a fixed synthetic anchor and declared duration; evidence records the computed values. |
| Hostile manifests | File size/count caps, safe YAML loading, bounded cron scan, no evaluation of embedded expressions. |
| Overlap with future upstream fixes | The oracle is a CI preflight, not a controller replacement; it reports the pre-merge configuration state that upstream controllers cannot see holistically. |

## Conclusion

Baysöz Labs <baysozlabs@proton.me> selects cert-manager renewal and ACME solver conformance because it is high-star, actively changing in 2026, operationally painful, and absent from the existing portfolio. The result is `baysoz-certlattice`: a deep production CLI/library with real rules, real SARIF output and deterministic gating.
