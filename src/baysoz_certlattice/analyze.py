"""Baysöz Labs <baysozlabs@proton.me> — cert-manager renewal conformance engine."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from hashlib import sha256
from datetime import datetime, timedelta, timezone
from typing import Any, Iterator
from urllib.parse import urlsplit

from .catalog import RULES, SEVERITY_RANK
from .cron import CronExpression, iter_window_starts_iter, load_timezone, parse_cron
from .durations import format_seconds, parse_go_duration
from .model import Resource

UTC = timezone.utc
_DEFAULT_DURATION = 90 * 86400.0
_MIN_DURATION = 3600.0
_MIN_RENEW_BEFORE = 300.0
_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.IGNORECASE)
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_PQ_ALGORITHMS = frozenset({"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"})
_SYNTHETIC_ANCHOR = datetime(2026, 1, 1, tzinfo=UTC)


@dataclass(frozen=True)
class AnalysisOptions:
    """Controller capabilities that change rule applicability."""

    ari_enabled: bool = True
    pq_enabled: bool = False


@dataclass(frozen=True)
class Finding:
    """A deterministic, reproducible rule violation."""

    rule_id: str
    severity: str
    message: str
    resource: str
    kind: str
    namespace: str
    name: str
    source: str
    path: str
    evidence: dict[str, Any]
    fingerprint: str


@dataclass(frozen=True)
class WindowConfig:
    """A validated renewal window."""

    index: int
    expression: CronExpression
    zone: Any
    duration: float
    cron: str
    timezone_name: str


def _text(value: object) -> str:
    return value if isinstance(value, str) else ""


def _mapping(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: object) -> list[Any]:
    return value if isinstance(value, list) else []


def _timestamp(value: object) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)


def _dns_name_valid(value: object) -> bool:
    if not isinstance(value, str) or not value or len(value) > 253:
        return False
    name = value.rstrip(".")
    labels = name.split(".")
    wildcard = labels[0] == "*"
    if wildcard:
        labels = labels[1:]
        if len(labels) < 2:
            return False
    if not labels or any(not label or len(label) > 63 for label in labels):
        return False
    if not wildcard and "*" in name:
        return False
    return all(_LABEL.fullmatch(label) is not None for label in labels)


def _domains_overlap(left: object, right: object) -> bool:
    left_domains = [_text(item).lower().rstrip(".") for item in _list(left)]
    right_domains = [_text(item).lower().rstrip(".") for item in _list(right)]
    if not left_domains or not right_domains:
        return True
    for first in left_domains:
        for second in right_domains:
            if first == second or first.endswith("." + second) or second.endswith("." + first):
                return True
    return False


def _event_condition(cert: Resource, reason: str, fragment: str) -> bool:
    for condition in _list(cert.status.get("conditions")):
        item = _mapping(condition)
        if reason and reason not in _text(item.get("reason")):
            continue
        if fragment and fragment not in _text(item.get("message")):
            continue
        return True
    return False


def _make_finding(
    resource: Resource,
    rule_id: str,
    message: str,
    path: str,
    evidence: dict[str, Any],
) -> Finding:
    rule = RULES[rule_id]
    material = "|".join(
        [
            rule_id,
            resource.identity,
            resource.source,
            path,
            message,
            repr(sorted(evidence.items(), key=lambda item: item[0])),
        ]
    )
    fingerprint = sha256(material.encode("utf-8")).hexdigest()[:16]
    return Finding(
        rule_id=rule_id,
        severity=rule.severity,
        message=message,
        resource=resource.identity,
        kind=resource.kind,
        namespace=resource.namespace,
        name=resource.name,
        source=resource.source,
        path=path,
        evidence=evidence,
        fingerprint=fingerprint,
    )


def _add(
    findings: list[Finding],
    resource: Resource,
    rule_id: str,
    message: str,
    path: str,
    evidence: dict[str, Any] | None = None,
) -> None:
    findings.append(_make_finding(resource, rule_id, message, path, evidence or {}))


def _identity_values(spec: dict[str, Any]) -> dict[str, Any]:
    return {
        "dnsNames": sorted(_text(item) for item in _list(spec.get("dnsNames"))),
        "ipAddresses": sorted(_text(item) for item in _list(spec.get("ipAddresses"))),
        "uris": sorted(_text(item) for item in _list(spec.get("uris"))),
        "emailAddresses": sorted(_text(item) for item in _list(spec.get("emailAddresses"))),
        "commonName": _text(spec.get("commonName")),
    }


def _check_identity(findings: list[Finding], cert: Resource, spec: dict[str, Any]) -> None:
    values = _identity_values(spec)
    if not any(values.values()):
        _add(
            findings,
            cert,
            "CERT005",
            "certificate has no subject identity fields",
            "/spec",
        )
    for index, name in enumerate(values["dnsNames"]):
        if not _dns_name_valid(name):
            _add(
                findings,
                cert,
                "CERT006",
                f"invalid DNS name or wildcard: {name!r}",
                f"/spec/dnsNames/{index}",
                {"name": name},
            )
    common_name = values["commonName"]
    if common_name and not _dns_name_valid(common_name):
        _add(
            findings,
            cert,
            "CERT006",
            f"invalid commonName: {common_name!r}",
            "/spec/commonName",
            {"name": common_name},
        )
    for index, address in enumerate(values["ipAddresses"]):
        try:
            ipaddress.ip_address(address)
        except ValueError:
            _add(
                findings,
                cert,
                "CERT006",
                f"invalid IP address: {address!r}",
                f"/spec/ipAddresses/{index}",
                {"address": address},
            )
    for index, uri in enumerate(values["uris"]):
        parsed = urlsplit(uri)
        if not parsed.scheme or not parsed.netloc:
            _add(
                findings,
                cert,
                "CERT006",
                f"invalid URI SAN: {uri!r}",
                f"/spec/uris/{index}",
                {"uri": uri},
            )
    for index, email in enumerate(values["emailAddresses"]):
        if _EMAIL.fullmatch(email) is None:
            _add(
                findings,
                cert,
                "CERT006",
                f"invalid email SAN: {email!r}",
                f"/spec/emailAddresses/{index}",
                {"email": email},
            )


def _renewal_buffer(
    cert: Resource,
    spec: dict[str, Any],
    findings: list[Finding],
) -> tuple[float | None, float | None]:
    duration = (
        parse_go_duration(spec.get("duration"))
        if "duration" in spec
        else _DEFAULT_DURATION
    )
    if duration is None or duration < _MIN_DURATION:
        _add(
            findings,
            cert,
            "CERT007",
            "duration must be a positive Go duration of at least 1h",
            "/spec/duration",
            {"duration": spec.get("duration")},
        )
        duration = None
    renew_before = spec.get("renewBefore")
    percentage = spec.get("renewBeforePercentage")
    if renew_before is not None and percentage is not None:
        _add(
            findings,
            cert,
            "CERT010",
            "renewBefore and renewBeforePercentage must not both be set",
            "/spec/renewBeforePercentage",
        )
    buffer: float | None = None
    if renew_before is not None:
        parsed = parse_go_duration(renew_before)
        if parsed is None or parsed < _MIN_RENEW_BEFORE:
            _add(
                findings,
                cert,
                "CERT008",
                "renewBefore must be at least 5m and use Go duration syntax",
                "/spec/renewBefore",
                {"renewBefore": renew_before},
            )
        else:
            buffer = parsed
    if percentage is not None:
        if isinstance(percentage, bool) or not isinstance(percentage, int):
            _add(
                findings,
                cert,
                "CERT011",
                "renewBeforePercentage must be an integer between 1 and 99",
                "/spec/renewBeforePercentage",
                {"renewBeforePercentage": percentage},
            )
        elif not 1 <= percentage <= 99:
            _add(
                findings,
                cert,
                "CERT011",
                "renewBeforePercentage must be between 1 and 99",
                "/spec/renewBeforePercentage",
                {"renewBeforePercentage": percentage},
            )
        elif duration is not None:
            buffer = duration * percentage / 100.0
    if buffer is None and duration is not None:
        buffer = duration / 3.0
    if duration is not None and buffer is not None and buffer >= duration:
        _add(
            findings,
            cert,
            "CERT009",
            "renewal buffer is greater than or equal to duration",
            "/spec/renewBefore",
            {
                "duration": format_seconds(duration),
                "effectiveRenewBefore": format_seconds(buffer),
            },
        )
    return duration, buffer


def _windows(cert: Resource, findings: list[Finding]) -> list[WindowConfig]:
    renewal = _mapping(cert.spec.get("renewal"))
    if not renewal:
        return []
    policy = renewal.get("policy")
    if policy not in ("RenewBefore", "Disabled"):
        _add(
            findings,
            cert,
            "CERT012",
            "renewal.policy must be RenewBefore or Disabled",
            "/spec/renewal/policy",
            {"policy": policy},
        )
    configs: list[WindowConfig] = []
    for index, raw in enumerate(_list(renewal.get("windows"))):
        window = _mapping(raw)
        base = f"/spec/renewal/windows/{index}"
        expression = parse_cron(window.get("cron"))
        if expression is None:
            _add(
                findings,
                cert,
                "CERT013",
                "renewal window cron is not a valid five-field expression",
                f"{base}/cron",
                {"cron": window.get("cron")},
            )
        zone = load_timezone(window.get("timezone"))
        if zone is None:
            _add(
                findings,
                cert,
                "CERT015",
                "renewal window timezone is not a valid IANA zone",
                f"{base}/timezone",
                {"timezone": window.get("timezone")},
            )
        seconds = parse_go_duration(window.get("windowDuration"))
        if seconds is None or seconds <= 0:
            _add(
                findings,
                cert,
                "CERT014",
                "windowDuration must be a positive Go duration",
                f"{base}/windowDuration",
                {"windowDuration": window.get("windowDuration")},
            )
        if expression is None or zone is None or seconds is None or seconds <= 0:
            continue
        configs.append(
            WindowConfig(
                index=index,
                expression=expression,
                zone=zone,
                duration=seconds,
                cron=_text(window.get("cron")),
                timezone_name=_text(window.get("timezone")) or "UTC",
            )
        )
    return configs


def _validity(cert: Resource, duration: float | None) -> tuple[datetime, datetime]:
    not_before = _timestamp(cert.status.get("notBefore")) or _SYNTHETIC_ANCHOR
    not_after = _timestamp(cert.status.get("notAfter"))
    if not_after is None:
        not_after = not_before + timedelta(seconds=duration or _DEFAULT_DURATION)
    return not_before, not_after


def _has_feasible_window(
    configs: list[WindowConfig],
    desired: datetime,
    not_after: datetime,
) -> bool:
    for config in configs:
        for start in iter_window_starts_iter(
            config.expression, config.zone, desired, not_after
        ):
            if start + timedelta(seconds=config.duration) >= desired:
                return True
    return False


def _window_intervals(
    configs: list[WindowConfig],
    lower: datetime,
    upper: datetime,
) -> Iterator[tuple[datetime, datetime]]:
    for config in configs:
        for start in iter_window_starts_iter(config.expression, config.zone, lower, upper):
            yield start, start + timedelta(seconds=config.duration)


def _check_windows(
    findings: list[Finding],
    cert: Resource,
    configs: list[WindowConfig],
    duration: float | None,
    buffer: float | None,
    policy: object,
) -> tuple[datetime, datetime]:
    not_before, not_after = _validity(cert, duration)
    if policy == "RenewBefore" and configs:
        desired = not_after - timedelta(seconds=buffer or (duration or _DEFAULT_DURATION) / 3.0)
        if not _has_feasible_window(configs, desired, not_after):
            _add(
                findings,
                cert,
                "CERT016",
                "no renewal window can be satisfied between renewal time and expiry",
                "/spec/renewal/windows",
                {
                    "desiredRenewalTime": desired.isoformat(),
                    "notAfter": not_after.isoformat(),
                    "windows": len(configs),
                },
            )
    return not_before, not_after


def _check_ari(
    findings: list[Finding],
    cert: Resource,
    options: AnalysisOptions,
    configs: list[WindowConfig],
    policy: object,
    not_before: datetime,
) -> None:
    acme = _mapping(cert.status.get("acme"))
    ari = _mapping(acme.get("ari"))
    if not ari:
        return
    if not options.ari_enabled:
        _add(
            findings,
            cert,
            "CERT028",
            "ARI status exists while the ARI feature gate is disabled",
            "/status/acme/ari",
            {"revision": cert.status.get("revision")},
        )
        return
    revision = cert.status.get("revision")
    if isinstance(revision, int) and revision > 1 and not _text(ari.get("certID")):
        _add(
            findings,
            cert,
            "CERT018",
            "renewed certificate has stale ARI status without certID",
            "/status/acme/ari/certID",
            {"revision": revision},
        )
    suggested = _mapping(ari.get("suggestedWindow"))
    start = _timestamp(suggested.get("start"))
    end = _timestamp(suggested.get("end"))
    if start is None or end is None or end <= start:
        _add(
            findings,
            cert,
            "CERT017",
            "ARI suggestedWindow is missing or has invalid bounds",
            "/status/acme/ari/suggestedWindow",
            {"suggestedWindow": suggested},
        )
    else:
        if start < not_before <= end:
            _add(
                findings,
                cert,
                "CERT019",
                "ARI window spans the backdated notBefore, allowing immediate reissue",
                "/status/acme/ari/suggestedWindow",
                {
                    "start": start.isoformat(),
                    "end": end.isoformat(),
                    "notBefore": not_before.isoformat(),
                },
            )
        if policy == "RenewBefore" and configs:
            overlap = any(
                max(start, window_start) <= min(end, window_end)
                for window_start, window_end in _window_intervals(
                    configs, start - timedelta(days=366), end
                )
            )
            if not overlap:
                _add(
                    findings,
                    cert,
                    "CERT017",
                    "ARI suggested window does not intersect any renewal window",
                    "/status/acme/ari/suggestedWindow",
                    {
                        "ariStart": start.isoformat(),
                        "ariEnd": end.isoformat(),
                        "renewalWindows": len(configs),
                    },
                )
        next_check = _timestamp(ari.get("nextCheck"))
        if next_check is not None and next_check > end:
            _add(
                findings,
                cert,
                "CERT020",
                "ARI nextCheck is after the suggested window has closed",
                "/status/acme/ari/nextCheck",
                {"nextCheck": next_check.isoformat(), "windowEnd": end.isoformat()},
            )
    if _event_condition(cert, "IncorrectIssuer", "previously issued by"):
        _add(
            findings,
            cert,
            "CERT021",
            "issuer migration with ARI replaces can produce permanent Order errors",
            "/status/conditions",
            {"issuerRef": cert.spec.get("issuerRef")},
        )


def _check_renewal_time(
    findings: list[Finding],
    cert: Resource,
    not_before: datetime,
    not_after: datetime,
) -> None:
    renewal_time = _timestamp(cert.status.get("renewalTime"))
    if renewal_time is None:
        return
    if not not_before <= renewal_time <= not_after:
        _add(
            findings,
            cert,
            "CERT030",
            "status.renewalTime is outside the current certificate validity",
            "/status/renewalTime",
            {
                "renewalTime": renewal_time.isoformat(),
                "notBefore": not_before.isoformat(),
                "notAfter": not_after.isoformat(),
            },
        )


def _check_key(findings: list[Finding], cert: Resource, options: AnalysisOptions) -> None:
    private_key = _mapping(cert.spec.get("privateKey"))
    algorithm = _text(private_key.get("algorithm")) or "RSA"
    size = private_key.get("size")
    valid = True
    if algorithm == "RSA":
        valid = size is None or size in (2048, 4096, 8192)
    elif algorithm == "ECDSA":
        valid = size is None or size in (256, 384, 521)
    elif algorithm == "Ed25519":
        valid = True
    elif algorithm in _PQ_ALGORITHMS:
        if not options.pq_enabled:
            _add(
                findings,
                cert,
                "CERT027",
                f"post-quantum algorithm {algorithm} requires an enabled feature gate",
                "/spec/privateKey/algorithm",
                {"algorithm": algorithm},
            )
    else:
        valid = False
    if not valid:
        _add(
            findings,
            cert,
            "CERT026",
            f"unsupported private key algorithm or size: {algorithm}/{size}",
            "/spec/privateKey",
            {"algorithm": algorithm, "size": size},
        )
    keystores = _mapping(cert.spec.get("keystores"))
    if "pkcs12" in keystores:
        pkcs12 = _mapping(keystores.get("pkcs12"))
        ref = _mapping(pkcs12.get("passwordSecretRef"))
        if not _text(ref.get("name")) or not _text(ref.get("key")):
            _add(
                findings,
                cert,
                "CERT029",
                "pkcs12 keystore requires a complete passwordSecretRef",
                "/spec/keystores/pkcs12/passwordSecretRef",
                {"passwordSecretRef": ref},
            )


def _issuer_key(kind: str, namespace: str, name: str) -> tuple[str, str, str]:
    return (kind, "" if kind == "ClusterIssuer" else namespace, name)


def _check_issuer_ref(
    findings: list[Finding],
    cert: Resource,
    issuers: dict[tuple[str, str, str], Resource],
) -> Resource | None:
    ref = _mapping(cert.spec.get("issuerRef"))
    name = _text(ref.get("name"))
    kind = _text(ref.get("kind")) or "Issuer"
    group = _text(ref.get("group")) or "cert-manager.io"
    if not name or group != "cert-manager.io" or kind not in ("Issuer", "ClusterIssuer"):
        _add(
            findings,
            cert,
            "CERT001",
            "issuerRef is missing, has an unknown group, or an unknown kind",
            "/spec/issuerRef",
            {"issuerRef": ref},
        )
        return None
    key = _issuer_key(kind, cert.namespace, name)
    issuer = issuers.get(key)
    if issuer is None:
        _add(
            findings,
            cert,
            "CERT002",
            f"issuer {kind}/{name} cannot be resolved from namespace {cert.namespace}",
            "/spec/issuerRef",
            {"kind": kind, "name": name, "namespace": cert.namespace},
        )
    return issuer


def _dns01_covers(solver: dict[str, Any], name: str) -> bool:
    dns01 = _mapping(solver.get("dns01"))
    base = name[2:] if name.startswith("*.") else name
    for provider in dns01.values():
        provider_spec = _mapping(provider)
        domains = _list(provider_spec.get("domains"))
        if _domains_overlap(domains, [base]):
            return True
    return False


def _check_wildcard_solver(
    findings: list[Finding],
    cert: Resource,
    issuer: Resource | None,
) -> None:
    names = [_text(item) for item in _list(cert.spec.get("dnsNames"))]
    wildcard = next((name for name in names if name.startswith("*.")), None)
    if wildcard is None or issuer is None:
        return
    solvers = _list(_mapping(issuer.spec.get("acme")).get("solvers"))
    if not any(
        "dns01" in _mapping(solver) and _dns01_covers(_mapping(solver), wildcard)
        for solver in solvers
    ):
        _add(
            findings,
            cert,
            "CERT022",
            f"wildcard {wildcard!r} has no matching DNS-01 solver in {issuer.identity}",
            "/spec/dnsNames",
            {"wildcard": wildcard, "issuer": issuer.identity},
        )


def _check_issuer(
    findings: list[Finding],
    issuer: Resource,
) -> None:
    acme = _mapping(issuer.spec.get("acme"))
    if not acme:
        return
    eab = acme.get("externalAccountBinding")
    if eab is not None:
        binding = _mapping(eab)
        ref = _mapping(binding.get("keySecretRef"))
        key_id = _text(binding.get("keyID"))
        if not key_id or not _text(ref.get("name")) or not _text(ref.get("key")):
            _add(
                findings,
                issuer,
                "CERT025",
                "externalAccountBinding requires keyID and a complete keySecretRef",
                "/spec/acme/externalAccountBinding",
                {"keyID": binding.get("keyID")},
            )
    solvers = _list(acme.get("solvers"))
    http_entries: list[tuple[int, str, Any]] = []
    dns_entries: list[tuple[int, str, Any]] = []
    for index, raw in enumerate(solvers):
        solver = _mapping(raw)
        base = f"/spec/acme/solvers/{index}"
        if "http01" not in solver and "dns01" not in solver:
            _add(
                findings,
                issuer,
                "CERT024",
                "solver has no http01 or dns01 provider",
                base,
                {"solver": solver},
            )
            continue
        http01 = _mapping(solver.get("http01"))
        if "http01" in solver:
            ingress = _mapping(http01.get("ingress"))
            if ingress and _text(ingress.get("name")) and not _text(ingress.get("class")):
                _add(
                    findings,
                    issuer,
                    "CERT024",
                    "http01 ingress.name requires an explicit ingress.class",
                    f"{base}/http01/ingress/class",
                    {"ingress": ingress},
                )
            http_entries.append(
                (index, _text(ingress.get("class")), solver.get("domains"))
            )
        dns01 = _mapping(solver.get("dns01"))
        if "dns01" in solver:
            if not dns01:
                _add(
                    findings,
                    issuer,
                    "CERT024",
                    "dns01 solver has no provider configuration",
                    f"{base}/dns01",
                )
            for provider_name, provider in dns01.items():
                dns_entries.append(
                    (index, _text(provider_name), _mapping(provider).get("domains"))
                )
    _check_http_overlap(findings, issuer, http_entries)
    _check_dns_overlap(findings, issuer, dns_entries)


def _check_http_overlap(
    findings: list[Finding],
    issuer: Resource,
    entries: list[tuple[int, str, Any]],
) -> None:
    for position, (index, ingress_class, domains) in enumerate(entries):
        for other_index, other_class, other_domains in entries[position + 1 :]:
            if ingress_class == other_class and _domains_overlap(domains, other_domains):
                _add(
                    findings,
                    issuer,
                    "CERT023",
                    "HTTP-01 solvers share ingress class and overlapping domains",
                    f"/spec/acme/solvers/{other_index}",
                    {"first": index, "second": other_index, "class": ingress_class},
                )


def _check_dns_overlap(
    findings: list[Finding],
    issuer: Resource,
    entries: list[tuple[int, str, Any]],
) -> None:
    for position, (index, provider, domains) in enumerate(entries):
        for other_index, other_provider, other_domains in entries[position + 1 :]:
            if provider == other_provider and _domains_overlap(domains, other_domains):
                _add(
                    findings,
                    issuer,
                    "CERT023",
                    "DNS-01 solvers share provider and overlapping domains",
                    f"/spec/acme/solvers/{other_index}",
                    {
                        "first": index,
                        "second": other_index,
                        "provider": provider,
                    },
                )


def analyze(
    resources: list[Resource],
    options: AnalysisOptions | None = None,
) -> list[Finding]:
    """Evaluate all certificates and issuers with deterministic rule ordering."""
    options = options or AnalysisOptions()
    findings: list[Finding] = []
    issuers: dict[tuple[str, str, str], Resource] = {}
    certificates: list[Resource] = []
    for resource in resources:
        if resource.kind in ("Issuer", "ClusterIssuer"):
            issuers[_issuer_key(resource.kind, resource.namespace, resource.name)] = resource
            _check_issuer(findings, resource)
        elif resource.kind == "Certificate":
            certificates.append(resource)
    secrets: dict[tuple[str, str], list[tuple[Resource, dict[str, Any]]]] = {}
    for cert in certificates:
        secret_name = _text(cert.spec.get("secretName"))
        if secret_name:
            secrets.setdefault((cert.namespace, secret_name), []).append(
                (cert, _identity_values(cert.spec))
            )
    for (namespace, secret_name), owners in secrets.items():
        if len(owners) < 2:
            continue
        for cert, identity in owners:
            if any(other != identity for _, other in owners):
                _add(
                    findings,
                    cert,
                    "CERT004",
                    f"Secret {namespace}/{secret_name} is shared by conflicting certificates",
                    "/spec/secretName",
                    {"secretName": secret_name, "owners": len(owners)},
                )
    for cert in certificates:
        spec = cert.spec
        issuer = _check_issuer_ref(findings, cert, issuers)
        if not _text(spec.get("secretName")):
            _add(findings, cert, "CERT003", "secretName is empty", "/spec/secretName")
        _check_identity(findings, cert, spec)
        duration, buffer = _renewal_buffer(cert, spec, findings)
        renewal = _mapping(spec.get("renewal"))
        policy = renewal.get("policy")
        configs = _windows(cert, findings)
        not_before, not_after = _check_windows(
            findings, cert, configs, duration, buffer, policy
        )
        _check_renewal_time(findings, cert, not_before, not_after)
        _check_ari(findings, cert, options, configs, policy, not_before)
        _check_key(findings, cert, options)
        _check_wildcard_solver(findings, cert, issuer)
    findings.sort(
        key=lambda item: (
            SEVERITY_RANK.get(item.severity, 3),
            item.rule_id,
            item.source,
            item.namespace,
            item.name,
            item.path,
            item.fingerprint,
        )
    )
    return findings


def analyze_text(
    text: str,
    source: str = "<memory>",
    options: AnalysisOptions | None = None,
) -> list[Finding]:
    """Analyze YAML manifests supplied as a string."""
    from .model import load_resources_from_text

    return analyze(load_resources_from_text(text, source), options)
