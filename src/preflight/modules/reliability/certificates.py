"""TLS certificates, and the day they stop working.

An expired certificate is the one outage with a date on it: every browser and
client refuses the connection at once, and nothing about the servers behind it
looks wrong. ACM renews the certificates it issues, but one that was imported
is only ever as fresh as the last person who remembered it. And ACM can only
renew what it can still validate: tidy away a DNS record nobody recognised,
and the renewal stops without a word to anyone who'd act on it.

Findings are filed under the certificate's ID with its domain as the name, and
the evidence never spells out a hostname: a redacted report drops names, and
couldn't recognise one in a sentence.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterator
from typing import Any

from preflight.core.findings import Finding, Resource, Severity
from preflight.core.scan import ScanContext, ignored, parse_timestamp
from preflight.modules.base import Check
from preflight.modules.reliability.common import (
    MODULE,
    confidence_for,
    environment_caveat,
    non_production,
)

#: How long before it expires a certificate is worth mentioning.
EXPIRY_WINDOW_DAYS = 30

#: ... or this much of its lifetime, if that's sooner. Tools that import
#: 90-day certificates replace them with a month to go, so a flat 30 days
#: would report every one of them just before its replacement arrived.
EXPIRY_WINDOW_SHARE = 0.25

#: ACM starts renewing up to 60 days ahead. Before that there's no renewal to
#: ask about, so a healthy certificate costs no extra call.
RENEWAL_WINDOW_DAYS = 60

#: Validation can take a while when nothing's wrong. Waiting longer than this
#: means the record it's looking for isn't there.
STUCK_AFTER_DAYS = 3

#: Why ACM gave up, for the reasons that say what to do about it.
FAILURE_REASONS = {
    "CAA_ERROR": "a CAA record on the domain doesn't allow Amazon to issue for it",
    "DOMAIN_NOT_ALLOWED": "the domain is on a list ACM won't issue for",
    "INVALID_PUBLIC_DOMAIN": "one of the names isn't a valid public domain",
    "NO_AVAILABLE_CONTACTS": "there was nobody to send the validation email to",
    "PCA_ACCESS_DENIED": "ACM isn't allowed to use the private CA that signs it",
    "PCA_INVALID_STATE": "the private CA that signs it isn't active",
    "PCA_RESOURCE_NOT_FOUND": "the private CA that signs it no longer exists",
}

#: What `InUseBy` ARNs point at, by service.
USERS = {
    "apigateway": ("API Gateway domain", "API Gateway domains"),
    "cloudfront": ("CloudFront distribution", "CloudFront distributions"),
    "elasticloadbalancing": ("load balancer", "load balancers"),
}

#: ListCertificates leaves out every key type but RSA 1024 and 2048 unless
#: it's asked for the rest, so an ECDSA certificate would never be seen.
KEY_TYPES = (
    "RSA_1024",
    "RSA_2048",
    "RSA_3072",
    "RSA_4096",
    "EC_prime256v1",
    "EC_secp384r1",
    "EC_secp521r1",
)


def expiring_certificates(ctx: ScanContext) -> Iterator[Finding]:
    """Certificates in use that have expired, or will before anyone notices, or can't be renewed."""
    for region in ctx.regions:
        for certificate in ctx.collect(
            "acm:ListCertificates",
            "CertificateSummaryList",
            region=region,
            Includes={"keyTypes": list(KEY_TYPES)},
        ):
            if certificate.get("Status") not in ("ISSUED", "EXPIRED"):
                continue
            if not certificate.get("InUse"):
                # Nothing serves it, so nothing breaks when it goes.
                continue
            ctx.looked_at()
            age = ctx.days_since(certificate.get("NotAfter"))
            if age is None:
                continue
            left = -age
            tags = dict(ctx.tags_for(region, str(certificate.get("CertificateArn"))))
            if ignored(tags) or non_production(tags):
                continue

            window = _window(certificate)
            if left > 0 and _renews_itself(certificate):
                if left > RENEWAL_WINDOW_DAYS:
                    continue
                detail = _detail(ctx, region, certificate)
                if _stuck(ctx, detail, left):
                    yield _renewal_finding(ctx, region, certificate, detail, tags, left)
            elif left <= window:
                detail = _detail(ctx, region, certificate)
                yield _expiry_finding(ctx, region, certificate, detail, tags, left, window)


def _detail(ctx: ScanContext, region: str, certificate: dict[str, Any]) -> dict[str, Any]:
    """What only DescribeCertificate knows: the renewal, and what uses it."""
    from preflight.core.aws import NotFound

    try:
        answer = ctx.call(
            "acm:DescribeCertificate",
            region=region,
            CertificateArn=str(certificate.get("CertificateArn")),
        )
    except NotFound:
        # Deleted since it was listed.
        return {}
    return answer.get("Certificate") or {}


def _stuck(ctx: ScanContext, detail: dict[str, Any], left: float) -> bool:
    """Whether the renewal needs somebody, rather than more time."""
    renewal = detail.get("RenewalSummary") or {}
    status = renewal.get("RenewalStatus")
    if status == "FAILED":
        return True
    if status != "PENDING_VALIDATION":
        return False
    waiting = ctx.days_since(renewal.get("UpdatedAt"))
    return left <= EXPIRY_WINDOW_DAYS or (waiting is not None and waiting >= STUCK_AFTER_DAYS)


def _used_by(detail: dict[str, Any]) -> str | None:
    """`It's used by 2 load balancers and 1 CloudFront distribution.`"""
    counts: Counter[tuple[str, str]] = Counter()
    for arn in detail.get("InUseBy") or ():
        parts = str(arn).split(":")
        service = parts[2] if len(parts) > 2 else ""
        counts[USERS.get(service, ("other resource", "other resources"))] += 1
    if not counts:
        return None
    named = [f"{count} {names[count > 1]}" for names, count in counts.most_common()]
    listed = " and ".join(filter(None, [", ".join(named[:-1]), named[-1]]))
    return f"It's used by {listed}."


def _window(certificate: dict[str, Any]) -> float:
    """How many days before expiry this certificate should have been replaced."""
    start = parse_timestamp(certificate.get("NotBefore"))
    end = parse_timestamp(certificate.get("NotAfter"))
    if start is None or end is None:
        return EXPIRY_WINDOW_DAYS
    lifetime = (end - start).total_seconds() / 86400
    return min(EXPIRY_WINDOW_DAYS, lifetime * EXPIRY_WINDOW_SHARE)


def _renews_itself(certificate: dict[str, Any]) -> bool:
    """Whether ACM will replace it without being asked."""
    return (
        certificate.get("Type") != "IMPORTED"
        and certificate.get("RenewalEligibility") != "INELIGIBLE"
    )


def _when(left: float) -> str:
    """`in 12 days`, `in 1 day`, `in less than a day`."""
    days = int(left)
    if days < 1:
        return "in less than a day"
    return f"in {days} day{'' if days == 1 else 's'}"


def _expiry_finding(
    ctx: ScanContext,
    region: str,
    certificate: dict[str, Any],
    detail: dict[str, Any],
    tags: dict[str, str],
    left: float,
    window: float,
) -> Finding:
    date = parse_timestamp(certificate.get("NotAfter")).date().isoformat()
    if left <= 0:
        title = "Certificate in use has expired"
        evidence = [
            f"It expired on {date} and is still attached to something. Clients that "
            "check certificates refuse to connect to anything serving it."
        ]
    else:
        title = f"Certificate in use expires {_when(left)}"
        evidence = [
            f"It expires on {date}. From then on browsers and API clients refuse to "
            "connect, all at once, while everything behind it looks healthy."
        ]
    used_by = _used_by(detail)
    if used_by:
        evidence.append(used_by)
    if certificate.get("Type") == "IMPORTED":
        evidence.append("It was imported, and ACM never renews an imported certificate.")
        recommendation = (
            "Get a new certificate and import it over this one, using the same ARN: "
            "everything that uses it picks up the new one with nothing to reattach. To "
            "stop doing this by hand, request a certificate from ACM with DNS validation "
            "and switch to that. It's free, and renews itself."
        )
    elif _renews_itself(certificate):
        evidence.append("ACM should have renewed it, and hasn't.")
        recommendation = (
            "Request a new certificate for the same names with DNS validation, and attach "
            "it in place of this one."
        )
    else:
        evidence.append("ACM says it isn't eligible for automatic renewal.")
        recommendation = (
            "Request a new certificate for the same names with DNS validation, and attach "
            "it in place of this one. ACM renews those itself while they're in use."
        )
    return _finding(
        ctx,
        region,
        certificate,
        tags,
        title=title,
        evidence=evidence,
        recommendation=recommendation,
        severity=Severity.HIGH if left <= window / 2 else Severity.MEDIUM,
    )


def _renewal_finding(
    ctx: ScanContext,
    region: str,
    certificate: dict[str, Any],
    detail: dict[str, Any],
    tags: dict[str, str],
    left: float,
) -> Finding:
    renewal = detail.get("RenewalSummary") or {}
    names = renewal.get("DomainValidationOptions") or ()
    waiting = [name for name in names if name.get("ValidationStatus") != "SUCCESS"]
    date = parse_timestamp(certificate.get("NotAfter")).date().isoformat()

    if renewal.get("RenewalStatus") == "FAILED":
        title = "Certificate in use that ACM failed to renew"
        reason = FAILURE_REASONS.get(str(renewal.get("RenewalStatusReason") or ""))
        what = f"ACM tried to renew it and gave up{f': {reason}' if reason else ''}."
        recommendation = (
            "Fix what stopped the renewal, then request a new certificate for the same "
            "names with DNS validation and attach it in place of this one."
        )
    else:
        title = "Certificate in use whose renewal is stuck"
        what = "ACM is trying to renew it and can't confirm you still control the domain."
        if waiting:
            what += f" {len(waiting)} of its {len(names)} name(s) didn't validate."
        if any(name.get("ValidationMethod") == "EMAIL" for name in waiting):
            recommendation = (
                "Approve the validation email ACM sent to the domain's contacts, or resend "
                "it from the certificate's page in the ACM console. Then replace this with a "
                "DNS-validated certificate, which renews without anyone reading email."
            )
        else:
            recommendation = (
                "Put back the CNAME record ACM checks. The certificate's page in the ACM "
                "console lists the record for each name; add any that are missing where the "
                "domain's DNS is hosted. ACM notices within a few hours and renews it, with "
                "nothing to reattach."
            )
    evidence = [
        what,
        f"It expires on {date}, {_when(left)}. Until then everything looks fine; after "
        "that, browsers and API clients refuse to connect.",
    ]
    used_by = _used_by(detail)
    if used_by:
        evidence.append(used_by)
    return _finding(
        ctx,
        region,
        certificate,
        tags,
        title=title,
        evidence=evidence,
        recommendation=recommendation,
        severity=Severity.HIGH if left <= EXPIRY_WINDOW_DAYS / 2 else Severity.MEDIUM,
    )


def _finding(
    ctx: ScanContext,
    region: str,
    certificate: dict[str, Any],
    tags: dict[str, str],
    *,
    title: str,
    evidence: list[str],
    recommendation: str,
    severity: Severity,
) -> Finding:
    arn = str(certificate.get("CertificateArn"))
    caveat = environment_caveat(tags)
    if caveat:
        evidence = [*evidence, caveat]
    return Finding(
        check="expiring-certificates",
        module=MODULE,
        title=title,
        resource=Resource(
            id=arn.rsplit("/", 1)[-1],
            kind="acm:certificate",
            region=region,
            name=str(certificate.get("DomainName") or "") or None,
            arn=arn,
            tags=tags,
        ),
        evidence=tuple(evidence),
        recommendation=recommendation,
        confidence=confidence_for(tags),
        severity=severity,
    )


EXPIRING_CERTIFICATES = Check(
    key="expiring-certificates",
    title="Certificates about to expire",
    looks_for=(
        "TLS certificates in use that have expired or soon will, and ones ACM is failing to renew."
    ),
    actions=("acm:ListCertificates", "acm:DescribeCertificate"),
    run=expiring_certificates,
)
