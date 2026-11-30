"""Baysöz Labs <baysozlabs@proton.me> — analyzer rule coverage tests."""

from __future__ import annotations

from baysoz_certlattice import AnalysisOptions, analyze_text

from .fixtures import certificate, cluster_issuer, documents, manifest, rule_ids


def test_baseline_certificate_and_issuer_are_clean() -> None:
    findings = analyze_text(documents(certificate(), cluster_issuer()))
    assert findings == []


def test_missing_issuer_and_secret_fields_are_reported() -> None:
    text = manifest(
        "Certificate",
        "broken",
        {"dnsNames": ["edge.example.com"], "issuerRef": {"group": "other"}},
    )
    assert {"CERT001", "CERT003"} <= set(rule_ids(analyze_text(text)))


def test_unresolvable_namespaced_issuer() -> None:
    text = documents(
        certificate(issuer_name="team", issuer_kind="Issuer"),
        manifest("Issuer", "team", {"acme": {"solvers": []}}, namespace="other"),
    )
    assert "CERT002" in rule_ids(analyze_text(text))


def test_secret_collision_with_conflicting_identity() -> None:
    text = documents(
        certificate("first", ["a.example.com"], secret_name="shared"),
        certificate("second", ["b.example.com"], secret_name="shared"),
        cluster_issuer(),
    )
    assert "CERT004" in rule_ids(analyze_text(text))


def test_empty_identity_and_invalid_sans() -> None:
    text = manifest(
        "Certificate",
        "empty",
        {
            "secretName": "empty-tls",
            "issuerRef": {"name": "acme", "kind": "ClusterIssuer", "group": "other"},
            "dnsNames": ["a.*.example.com", "bad_name.example.com"],
            "ipAddresses": ["999.1.1.1"],
            "uris": ["not-a-uri"],
            "emailAddresses": ["broken"],
        },
    )
    rules = rule_ids(analyze_text(text))
    assert "CERT005" not in rules
    assert {"CERT001", "CERT006"} <= set(rules)


def test_duration_and_renew_before_bounds() -> None:
    text = documents(
        certificate(spec_extra={"duration": "30m", "renewBefore": "1m"}),
        cluster_issuer(),
    )
    assert {"CERT007", "CERT008"} <= set(rule_ids(analyze_text(text)))


def test_renewal_buffer_must_be_shorter_than_duration() -> None:
    text = documents(
        certificate(spec_extra={"duration": "1h", "renewBefore": "1h"}),
        cluster_issuer(),
    )
    assert "CERT009" in rule_ids(analyze_text(text))


def test_conflicting_and_invalid_renewal_fields() -> None:
    text = documents(
        certificate(
            spec_extra={
                "renewBefore": "360h",
                "renewBeforePercentage": 120,
            }
        ),
        cluster_issuer(),
    )
    assert {"CERT010", "CERT011"} <= set(rule_ids(analyze_text(text)))


def test_invalid_renewal_policy() -> None:
    text = documents(
        certificate(spec_extra={"renewal": {"policy": "Sometimes"}}),
        cluster_issuer(),
    )
    assert "CERT012" in rule_ids(analyze_text(text))


def test_invalid_cron_timezone_and_window_duration() -> None:
    text = documents(
        certificate(
            spec_extra={
                "renewal": {
                    "policy": "RenewBefore",
                    "windows": [
                        {
                            "cron": "not a cron",
                            "timezone": "Mars/Olympus",
                            "windowDuration": "0s",
                        }
                    ],
                }
            }
        ),
        cluster_issuer(),
    )
    assert {"CERT013", "CERT014", "CERT015"} <= set(rule_ids(analyze_text(text)))


def test_infeasible_window_is_detected() -> None:
    text = documents(
        certificate(
            spec_extra={
                "duration": "1h",
                "renewBefore": "5m",
                "renewal": {
                    "policy": "RenewBefore",
                    "windows": [
                        {"cron": "0 0 * * *", "windowDuration": "1m"}
                    ],
                },
            }
        ),
        cluster_issuer(),
    )
    assert "CERT016" in rule_ids(analyze_text(text))


def test_feasible_window_passes() -> None:
    text = documents(
        certificate(
            spec_extra={
                "renewal": {
                    "policy": "RenewBefore",
                    "windows": [
                        {"cron": "0 2 * * *", "windowDuration": "7h"}
                    ],
                }
            }
        ),
        cluster_issuer(),
    )
    assert "CERT016" not in rule_ids(analyze_text(text))


def test_ari_window_conflicts_with_renewal_window() -> None:
    status = {
        "notBefore": "2026-01-01T00:00:00Z",
        "notAfter": "2026-04-01T00:00:00Z",
        "revision": 1,
        "acme": {
            "ari": {
                "certID": "abc",
                "suggestedWindow": {
                    "start": "2026-03-10T00:00:00Z",
                    "end": "2026-03-15T00:00:00Z",
                },
            }
        },
    }
    text = documents(
        certificate(
            spec_extra={
                "renewal": {
                    "policy": "RenewBefore",
                    "windows": [
                        {"cron": "0 0 1 * *", "windowDuration": "6h"}
                    ],
                }
            },
            status=status,
        ),
        cluster_issuer(),
    )
    assert "CERT017" in rule_ids(analyze_text(text))


def test_stale_ari_window_without_cert_id() -> None:
    status = {
        "notBefore": "2026-01-01T00:00:00Z",
        "notAfter": "2026-04-01T00:00:00Z",
        "revision": 2,
        "acme": {
            "ari": {
                "suggestedWindow": {
                    "start": "2026-01-20T00:00:00Z",
                    "end": "2026-01-22T00:00:00Z",
                }
            }
        },
    }
    findings = analyze_text(documents(certificate(status=status), cluster_issuer()))
    assert "CERT018" in rule_ids(findings)
    assert "CERT019" not in rule_ids(findings)


def test_ari_window_spanning_backdated_not_before() -> None:
    status = {
        "notBefore": "2026-01-10T00:00:00Z",
        "notAfter": "2026-04-10T00:00:00Z",
        "acme": {
            "ari": {
                "certID": "abc",
                "suggestedWindow": {
                    "start": "2026-01-05T00:00:00Z",
                    "end": "2026-01-15T00:00:00Z",
                },
            }
        },
    }
    assert "CERT019" in rule_ids(
        analyze_text(documents(certificate(status=status), cluster_issuer()))
    )


def test_ari_next_check_after_window_end() -> None:
    status = {
        "acme": {
            "ari": {
                "certID": "abc",
                "suggestedWindow": {
                    "start": "2026-02-01T00:00:00Z",
                    "end": "2026-02-02T00:00:00Z",
                },
                "nextCheck": "2026-02-03T00:00:00Z",
            }
        }
    }
    assert "CERT020" in rule_ids(
        analyze_text(documents(certificate(status=status), cluster_issuer()))
    )


def test_cross_ca_issuer_change_with_ari() -> None:
    status = {
        "acme": {"ari": {"certID": "abc"}},
        "conditions": [
            {
                "type": "Ready",
                "reason": "IncorrectIssuer",
                "message": "Secret was previously issued by ClusterIssuer/other-ca",
            }
        ],
    }
    assert "CERT021" in rule_ids(
        analyze_text(documents(certificate(status=status), cluster_issuer()))
    )


def test_wildcard_requires_dns01_solver() -> None:
    solvers = [{"http01": {"ingress": {"class": "nginx"}}}]
    text = documents(
        certificate(dns_names=["*.example.com"]),
        cluster_issuer(solvers=solvers),
    )
    assert "CERT022" in rule_ids(analyze_text(text))


def test_matching_dns01_solver_allows_wildcard() -> None:
    text = documents(
        certificate(dns_names=["*.example.com"]),
        cluster_issuer(),
    )
    assert "CERT022" not in rule_ids(analyze_text(text))


def test_overlapping_solvers_are_warned() -> None:
    solvers = [
        {"dns01": {"cloudflare": {"domains": ["example.com"]}}},
        {"dns01": {"cloudflare": {"domains": ["sub.example.com"]}}},
    ]
    assert "CERT023" in rule_ids(analyze_text(cluster_issuer(solvers=solvers)))


def test_malformed_solver_and_incomplete_eab() -> None:
    text = cluster_issuer(
        solvers=[{"unknown": {}}],
        acme_extra={
            "externalAccountBinding": {"keyID": "kid", "keySecretRef": {"name": "eab"}}
        },
    )
    assert {"CERT024", "CERT025"} <= set(rule_ids(analyze_text(text)))


def test_key_algorithm_and_feature_gate() -> None:
    classical = documents(
        certificate(spec_extra={"privateKey": {"algorithm": "RSA", "size": 1024}}),
        cluster_issuer(),
    )
    assert "CERT026" in rule_ids(analyze_text(classical))
    quantum = documents(
        certificate(spec_extra={"privateKey": {"algorithm": "ML-DSA-65"}}),
        cluster_issuer(),
    )
    assert "CERT027" in rule_ids(analyze_text(quantum))
    allowed = analyze_text(quantum, options=AnalysisOptions(pq_enabled=True))
    assert "CERT027" not in rule_ids(allowed)


def test_disabled_ari_gate_reports_stale_status() -> None:
    status = {
        "acme": {
            "ari": {
                "certID": "abc",
                "suggestedWindow": {
                    "start": "2026-02-01T00:00:00Z",
                    "end": "2026-02-02T00:00:00Z",
                },
            }
        }
    }
    findings = analyze_text(
        documents(certificate(status=status), cluster_issuer()),
        options=AnalysisOptions(ari_enabled=False),
    )
    assert "CERT028" in rule_ids(findings)


def test_pkcs12_keystore_requires_password_secret() -> None:
    text = documents(
        certificate(spec_extra={"keystores": {"pkcs12": {}}}),
        cluster_issuer(),
    )
    assert "CERT029" in rule_ids(analyze_text(text))


def test_renewal_time_outside_validity() -> None:
    status = {
        "notBefore": "2026-01-01T00:00:00Z",
        "notAfter": "2026-04-01T00:00:00Z",
        "renewalTime": "2026-05-01T00:00:00Z",
    }
    assert "CERT030" in rule_ids(
        analyze_text(documents(certificate(status=status), cluster_issuer()))
    )


def test_analysis_is_deterministic() -> None:
    text = documents(
        certificate(status={"revision": 3}),
        cluster_issuer(),
    )
    first = analyze_text(text)
    second = analyze_text(text)
    assert [item.fingerprint for item in first] == [item.fingerprint for item in second]
