"""Baysöz Labs <baysozlabs@proton.me> — deterministic rule catalog."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    """A published check with remediation and upstream evidence."""

    rule_id: str
    title: str
    severity: str
    rationale: str
    remediation: str
    references: tuple[str, ...]


_RULES: tuple[Rule, ...] = (
    Rule(
        "CERT001",
        "Certificate has no usable issuerRef",
        "error",
        "cert-manager cannot issue a Certificate without a named issuer.",
        "Set spec.issuerRef.name and use group cert-manager.io.",
        ("https://cert-manager.io/docs/concepts/issuer/",),
    ),
    Rule(
        "CERT002",
        "Issuer reference cannot be resolved",
        "error",
        "A namespaced Issuer is only visible in its own namespace; a missing "
        "issuer leaves the Certificate permanently unissued.",
        "Create the Issuer in the same namespace or reference an existing ClusterIssuer.",
        ("https://cert-manager.io/docs/concepts/issuer/",),
    ),
    Rule(
        "CERT003",
        "Certificate has no secretName",
        "error",
        "spec.secretName is the destination Secret consumed by workloads.",
        "Set spec.secretName to a unique, non-empty Secret name.",
        ("https://cert-manager.io/docs/concepts/certificate/",),
    ),
    Rule(
        "CERT004",
        "Secret name collision with different identity",
        "error",
        "Two Certificates writing one Secret with different names or issuers "
        "cause last-writer-wins outages and silent trust changes.",
        "Give each distinct certificate identity a distinct Secret name.",
        ("https://cert-manager.io/docs/concepts/certificate/",),
    ),
    Rule(
        "CERT005",
        "Certificate declares no requester identity",
        "error",
        "A Certificate with no names, addresses, URIs or email addresses cannot "
        "produce a usable leaf certificate.",
        "Declare dnsNames, ipAddresses, uris, emailAddresses or commonName.",
        ("https://cert-manager.io/docs/concepts/certificate/",),
    ),
    Rule(
        "CERT006",
        "Invalid DNS name or wildcard placement",
        "error",
        "Wildcards are only valid as the complete leftmost label and malformed "
        "names are rejected by CAs after consuming issuance quota.",
        "Use names such as '*.example.com'; never 'a.*.example.com' or '_bad'.",
        ("https://datatracker.ietf.org/doc/html/rfc6125",),
    ),
    Rule(
        "CERT007",
        "Invalid or too-short certificate duration",
        "error",
        "cert-manager requires an explicit duration of at least one hour when set.",
        "Use a Go duration such as 2160h or 90d-equivalent hours.",
        ("https://cert-manager.io/docs/usage/certificate/",),
    ),
    Rule(
        "CERT008",
        "Invalid renewal buffer",
        "error",
        "An unparsable or sub-five-minute renewBefore produces invalid or "
        "runaway renewal schedules.",
        "Set renewBefore to at least 5m, or use renewBeforePercentage.",
        ("https://cert-manager.io/docs/usage/certificate/",),
    ),
    Rule(
        "CERT009",
        "Renewal buffer is not shorter than duration",
        "error",
        "duration must exceed the effective renewBefore; otherwise renewal is "
        "due immediately and can loop until the CA rate-limits the identifier.",
        "Reduce renewBefore/renewBeforePercentage or increase duration.",
        ("https://github.com/cert-manager/cert-manager/issues/8993",),
    ),
    Rule(
        "CERT010",
        "Both renewBefore and renewBeforePercentage are set",
        "error",
        "The two fields define the same buffer through different semantics; "
        "setting both creates ambiguous operational intent.",
        "Keep exactly one of renewBefore or renewBeforePercentage.",
        ("https://cert-manager.io/docs/usage/certificate/",),
    ),
    Rule(
        "CERT011",
        "renewBeforePercentage outside 1..99",
        "error",
        "A percentage of zero or more than the lifetime cannot yield a valid "
        "renewal point.",
        "Use a value between 1 and 99.",
        ("https://cert-manager.io/docs/usage/certificate/",),
    ),
    Rule(
        "CERT012",
        "Unknown renewal policy",
        "error",
        "spec.renewal.policy only accepts RenewBefore or Disabled.",
        "Set policy to RenewBefore or Disabled.",
        ("https://cert-manager.io/docs/usage/certificate/",),
    ),
    Rule(
        "CERT013",
        "Invalid renewal-window cron",
        "error",
        "cert-manager validates cron syntax but not feasibility; an invalid "
        "expression is rejected at admission.",
        "Use a five-field cron expression such as '0 2 * * 1-5'.",
        ("https://github.com/cert-manager/cert-manager/issues/9146",),
    ),
    Rule(
        "CERT014",
        "Invalid renewal windowDuration",
        "error",
        "A zero or missing windowDuration is a known controller panic vector.",
        "Set windowDuration to a positive Go duration.",
        ("https://github.com/cert-manager/cert-manager/issues/9100",),
    ),
    Rule(
        "CERT015",
        "Invalid renewal-window timezone",
        "error",
        "Window starts are resolved in an IANA timezone; an unknown zone makes "
        "the schedule non-deterministic.",
        "Use an IANA name such as Europe/London or leave timezone empty for UTC.",
        ("https://github.com/cert-manager/cert-manager/issues/9146",),
    ),
    Rule(
        "CERT016",
        "Renewal windows cannot be satisfied before expiry",
        "error",
        "Admission accepts some infeasible windows; every reconcile then fails "
        "with WindowError while the trigger controller renews out of window.",
        "Widen windowDuration, increase certificate duration, or add a more "
        "frequent window.",
        ("https://github.com/cert-manager/cert-manager/issues/9146",),
    ),
    Rule(
        "CERT017",
        "ARI suggested window misses every renewal window",
        "error",
        "cert-manager currently renews outside configured windows when the CA "
        "suggestion does not intersect them, with only a transient event.",
        "Align renewal windows with CA guidance or disable ARI for that issuer.",
        ("https://github.com/cert-manager/cert-manager/issues/9639",),
    ),
    Rule(
        "CERT018",
        "Stale ARI window without certID",
        "error",
        "Without status.acme.ari.certID a renewed certificate can reuse the "
        "previous suggestedWindow and enter a duplicate-issuance loop.",
        "Upgrade to a cert-manager build that records certID and re-poll ARI "
        "after issuance.",
        ("https://github.com/cert-manager/cert-manager/issues/8993",),
    ),
    Rule(
        "CERT019",
        "ARI window overlaps backdated notBefore",
        "error",
        "CA backdating can make a stale suggested window appear current, "
        "defeating the prior-revision guard and causing rapid reissuance.",
        "Ensure ARI status is refreshed on renewal and avoid short-lived "
        "profiles until the fixed controller version is deployed.",
        ("https://github.com/cert-manager/cert-manager/issues/8993",),
    ),
    Rule(
        "CERT020",
        "ARI nextCheck is later than suggestedWindow end",
        "warning",
        "A delayed poll can leave a stale suggestion active during the entire "
        "renewal decision, producing herd or rate-limit incidents.",
        "Inspect CA Retry-After handling and controller ARI feature-gate version.",
        ("https://github.com/cert-manager/cert-manager/issues/8993",),
    ),
    Rule(
        "CERT021",
        "Issuer migration combined with ARI replaces",
        "error",
        "An ARI 'replaces' certID from a different CA is rejected by ACME "
        "servers, leaving Orders permanently errored.",
        "Clear stale ARI status or rotate the Certificate resource during CA "
        "migration.",
        ("https://github.com/cert-manager/cert-manager/issues/9074",),
    ),
    Rule(
        "CERT022",
        "Wildcard certificate has no DNS-01 solver",
        "error",
        "HTTP-01 cannot validate a wildcard identifier; ACME Orders fail after "
        "the challenge is presented.",
        "Configure a dns01 solver covering the wildcard base domain.",
        ("https://cert-manager.io/docs/configuration/acme/dns01/",),
    ),
    Rule(
        "CERT023",
        "Overlapping ACME solvers shadow each other",
        "warning",
        "cert-manager selects the first matching solver; overlapping selectors "
        "silently disable the intended challenge path.",
        "Make domain selectors and ingress classes mutually exclusive.",
        ("https://cert-manager.io/docs/configuration/acme/",),
    ),
    Rule(
        "CERT024",
        "Malformed ACME solver",
        "error",
        "A solver without a challenge provider (or with an ingress name but no "
        "class) is unusable at challenge time.",
        "Declare exactly one supported http01 or dns01 provider with complete "
        "fields.",
        ("https://cert-manager.io/docs/configuration/acme/",),
    ),
    Rule(
        "CERT025",
        "Incomplete externalAccountBinding",
        "error",
        "ACME servers that require EAB reject Orders missing keyID or keySecretRef.",
        "Provide keyID, keySecretRef.name and keySecretRef.key.",
        ("https://cert-manager.io/docs/configuration/acme/",),
    ),
    Rule(
        "CERT026",
        "Unsupported private key algorithm or size",
        "error",
        "Invalid key parameters fail CertificateRequest processing or create "
        "weak keys in production.",
        "Use RSA 2048/4096/8192, ECDSA 256/384/521, Ed25519, or an enabled "
        "ML-DSA variant.",
        ("https://cert-manager.io/docs/usage/certificate/",),
    ),
    Rule(
        "CERT027",
        "Post-quantum key algorithm without feature gate",
        "error",
        "ML-DSA issuance is cancelled by the controller guard unless the "
        "matching feature gate is enabled.",
        "Enable the ML-DSA feature gate deliberately or use a classical key.",
        ("https://github.com/cert-manager/cert-manager/issues/9638",),
    ),
    Rule(
        "CERT028",
        "ARI status present while ARI gate is disabled",
        "warning",
        "Status fields from a previous controller configuration can mask the "
        "actual renewal policy after a gate is turned off.",
        "Reconcile or clear stale ARI status during controller configuration changes.",
        ("https://github.com/cert-manager/cert-manager/issues/9028",),
    ),
    Rule(
        "CERT029",
        "PKCS#12 keystore has no passwordSecretRef",
        "error",
        "cert-manager cannot emit an encrypted PKCS#12 keystore without a "
        "password Secret reference.",
        "Set keystores.pkcs12.passwordSecretRef with name and key.",
        ("https://cert-manager.io/docs/usage/certificate/",),
    ),
    Rule(
        "CERT030",
        "renewalTime lies outside certificate validity",
        "warning",
        "A renewalTime outside notBefore..notAfter indicates stale status or "
        "CA-fixed durations diverging from requested values.",
        "Inspect the issued Secret and refresh Certificate status before "
        "trusting automation.",
        ("https://cert-manager.io/docs/usage/certificate/",),
    ),
)

RULES: dict[str, Rule] = {rule.rule_id: rule for rule in _RULES}
SEVERITY_RANK = {"error": 0, "warning": 1, "info": 2}


def get_rule(rule_id: str) -> Rule:
    """Return a rule or raise KeyError for unknown identifiers."""
    return RULES[rule_id.upper()]
