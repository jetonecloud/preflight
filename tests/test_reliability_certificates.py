"""Certificates in use that are about to stop working."""

from __future__ import annotations

import pytest
from conftest import days_ago, denied, findings, make_context, run, tags

from preflight.core.findings import Confidence, Severity
from preflight.core.scan import run_check
from preflight.modules.reliability.certificates import EXPIRING_CERTIFICATES, KEY_TYPES

ARN = "arn:aws:acm:us-east-1:123456789012:certificate/"


def certificate(identifier="11111111-aaaa", left=12.5, lifetime=365, **extra):
    """An imported certificate with `left` days to go, attached to something."""
    return {
        "CertificateArn": ARN + identifier,
        "DomainName": "shop.example.com",
        "Status": "ISSUED",
        "Type": "IMPORTED",
        "InUse": True,
        "RenewalEligibility": "INELIGIBLE",
        "NotBefore": days_ago(lifetime - left),
        "NotAfter": days_ago(-left),
        **extra,
    }


def issued(**extra):
    """One ACM issued, and renews."""
    return certificate(**{"Type": "AMAZON_ISSUED", "RenewalEligibility": "ELIGIBLE", **extra})


def account(*certificates, **more):
    return {"list_certificates": {"CertificateSummaryList": list(certificates)}, **more}


def tagged(**pairs):
    mapping = {"ResourceARN": ARN + "11111111-aaaa", "Tags": tags(**pairs)}
    return {"get_resources": {"ResourceTagMappingList": [mapping]}}


def test_a_certificate_with_months_to_go_is_fine():
    outcome = run(EXPIRING_CERTIFICATES, account(certificate(left=200)))
    assert outcome.findings == ()
    assert outcome.examined == 1


def test_flags_an_imported_certificate_about_to_expire():
    (found,) = findings(EXPIRING_CERTIFICATES, account(certificate()))
    assert found.title == "Certificate in use expires in 12 days"
    assert found.resource.id == "11111111-aaaa"
    assert found.resource.name == "shop.example.com"
    assert found.level is Severity.HIGH
    assert found.confidence is Confidence.MEDIUM
    assert "2026-06-28" in found.evidence[0]
    assert any("never renews an imported" in line for line in found.evidence)


@pytest.mark.parametrize(
    ("left", "title"),
    [
        (1.5, "Certificate in use expires in 1 day"),
        (0.4, "Certificate in use expires in less than a day"),
        (-3, "Certificate in use has expired"),
    ],
)
def test_says_how_long_is_left(left, title):
    (found,) = findings(EXPIRING_CERTIFICATES, account(certificate(left=left)))
    assert found.title == title
    assert found.level is Severity.HIGH


def test_a_few_weeks_is_less_urgent():
    (found,) = findings(EXPIRING_CERTIFICATES, account(certificate(left=25)))
    assert found.level is Severity.MEDIUM


def test_short_lived_certificates_are_given_time_to_be_replaced():
    """Tools that import 90-day certificates replace them with a month to go."""
    assert findings(EXPIRING_CERTIFICATES, account(certificate(left=28, lifetime=90))) == ()
    (late,) = findings(EXPIRING_CERTIFICATES, account(certificate(left=20, lifetime=90)))
    assert late.level is Severity.MEDIUM


def test_nothing_breaks_when_an_unused_certificate_expires():
    outcome = run(EXPIRING_CERTIFICATES, account(certificate(InUse=False)))
    assert outcome.findings == ()
    assert outcome.examined == 0


def test_a_certificate_never_issued_is_left_alone():
    pending = certificate(Status="PENDING_VALIDATION", NotAfter=None)
    assert findings(EXPIRING_CERTIFICATES, account(pending)) == ()


def test_acm_is_trusted_to_renew_its_own():
    assert findings(EXPIRING_CERTIFICATES, account(issued(left=20))) == ()


def test_one_acm_wont_renew_is_flagged():
    (found,) = findings(EXPIRING_CERTIFICATES, account(issued(RenewalEligibility="INELIGIBLE")))
    assert any("isn't eligible" in line for line in found.evidence)


def test_one_acm_let_expire_is_flagged():
    (found,) = findings(EXPIRING_CERTIFICATES, account(issued(left=-1, Status="EXPIRED")))
    assert found.title == "Certificate in use has expired"


def test_believes_the_tags():
    dev = account(certificate(), **tagged(Environment="staging"))
    quiet = account(certificate(), **tagged(**{"preflight:ignore": "true"}))
    assert findings(EXPIRING_CERTIFICATES, dev) == ()
    assert findings(EXPIRING_CERTIFICATES, quiet) == ()
    (found,) = findings(EXPIRING_CERTIFICATES, account(certificate(), **tagged(Environment="prod")))
    assert found.confidence is Confidence.HIGH


def test_asks_for_every_key_type():
    """Left to itself, ACM lists RSA 2048 and says nothing about the rest."""
    ctx = make_context(account())
    run_check(ctx, EXPIRING_CERTIFICATES)
    calls = ctx.session.client("acm", "us-east-1").calls
    assert ("list_certificates", {"Includes": {"keyTypes": list(KEY_TYPES)}}) in calls


def test_the_domain_is_only_ever_the_name():
    """Redaction drops names, but can't spot a hostname in a sentence."""
    for cert in (certificate(), certificate(left=-1), issued(left=-1)):
        (found,) = findings(EXPIRING_CERTIFICATES, account(cert))
        prose = " ".join((found.title, *found.evidence, found.recommendation))
        assert "example.com" not in prose


def test_skipped_without_permission():
    outcome = run(EXPIRING_CERTIFICATES, {"list_certificates": denied("ListCertificates")})
    assert outcome.status == "skipped"
    assert outcome.missing_action == "acm:ListCertificates"
