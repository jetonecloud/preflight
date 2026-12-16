"""Several accounts added up: the totals, the order, and what's shared."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import timedelta

import pytest
from conftest import NOW
from test_report import finding, outcome, result

from preflight.core.compare import exports_in
from preflight.core.findings import Severity
from preflight.core.overview import AccountScan, Overview, Unread, names, write
from preflight.core.report import Account
from preflight.modules.cost import COST

VOLUMES, ADDRESSES = COST.checks[0], COST.checks[1]


def scanned(name, account_id, *outcomes):
    account = Account(id=account_id, arn="arn:aws:iam::x:role/y", name=name)
    return AccountScan(name, result(outcomes, account=account))


def overview(*scans, unread=()):
    return Overview(tuple(scans), tuple(unread), NOW - timedelta(seconds=30), NOW)


@pytest.fixture
def estate():
    """Production is cheap and dangerous, staging is wasteful, dev is clean."""
    return overview(
        scanned("dev", "333333333333", outcome()),
        scanned(
            "staging",
            "222222222222",
            outcome([finding(monthly=90.0), finding(resource_id="vol-2", monthly=10.0)]),
            outcome([finding(resource_id="eip-1", monthly=4.0)], check=ADDRESSES),
        ),
        scanned(
            "production",
            "111111111111",
            outcome([finding(monthly=20.0, severity=Severity.HIGH)]),
        ),
        unread=[Unread("sandbox", "Not allowed to assume the role.", "Check the trust policy.")],
    )


def test_the_totals_are_the_accounts_added_up(estate):
    assert estate.monthly_usd == 124.0
    assert len(estate.findings) == 4
    assert estate.by_severity == {"high": 1, "medium": 1, "low": 2}


def test_the_headline_is_the_worst_across_accounts_and_says_which(estate):
    assert [(item.account, item.finding.monthly_usd) for item in estate.headline] == [
        ("staging", 90.0),
        ("production", 20.0),
        ("staging", 10.0),
    ]


def test_accounts_are_ordered_by_danger_before_money(estate):
    assert [scan.name for scan in estate.ranked()] == ["production", "staging", "dev"]


def test_shared_is_only_what_more_than_one_account_has(estate):
    (shared,) = estate.shared()
    assert shared.check is VOLUMES
    assert shared.accounts == ("staging", "production")
    assert len(shared.findings) == 3
    assert shared.monthly_usd == 120.0


def test_several_findings_in_one_account_are_not_shared():
    alone = overview(scanned("a", "1" * 12, outcome([finding(), finding(resource_id="vol-2")])))
    assert alone.shared() == ()


def test_something_shared_that_has_no_price_has_no_price():
    unpriced = outcome([finding(monthly=None)])
    both = overview(scanned("a", "1" * 12, unpriced), scanned("b", "2" * 12, unpriced))
    assert both.shared()[0].monthly_usd is None
    assert not both.priced


def test_a_check_that_could_not_run_is_counted_against_its_account():
    scan = scanned("a", "1" * 12, outcome(status="skipped", reason="denied"))
    assert scan.incomplete == 1


def test_the_export_names_every_account_including_the_one_not_read(estate):
    data = json.loads(estate.to_json())
    assert data["schema_version"] == 1
    assert data["summary"]["accounts_read"] == 3
    assert data["summary"]["accounts_not_read"] == 1
    assert [account["name"] for account in data["accounts"]] == ["production", "staging", "dev"]
    assert data["not_read"][0]["name"] == "sandbox"
    assert data["start_here"][0]["account"] == "staging"
    assert data["shared"][0]["accounts"] == ["staging", "production"]


def test_the_overview_is_not_mistaken_for_a_scan_by_diff(estate, tmp_path):
    path = write(estate, tmp_path)
    assert path.name == "preflight-accounts-20260615-120000.json"
    assert exports_in(tmp_path) == []


def test_an_account_with_a_name_is_called_by_it():
    plain = Account(id="1" * 12, arn="")
    assert plain.label == "111111111111"
    assert replace(plain, name="production").label == "production (111111111111)"


def test_names_read_as_a_sentence():
    assert names(["a"]) == "a"
    assert names(["a", "b"]) == "a and b"
    assert names(["a", "b", "c"]) == "a, b and c"


# --- redaction ------------------------------------------------------------


def test_redacted_accounts_stay_apart_and_lose_their_names():
    scans = [
        scanned(name, number * 12, outcome([finding()])).redact(index)
        for index, (name, number) in enumerate((("production", "1"), ("staging", "2")), start=1)
    ]
    missing = Unread("sandbox", "No profile called 'acme-sandbox'.", "Try acme.").redact(3)
    hidden = replace(overview(*scans, unread=[missing]), redacted=True)
    text = hidden.to_json() + "".join(scan.result.to_json() for scan in hidden.scans)
    for secret in ("production", "staging", "sandbox", "acme", "1" * 12, "2" * 12):
        assert secret not in text
    assert [scan.result.account.id for scan in hidden.scans] == ["account-1", "account-2"]
    stems = {scan.result.filename_stem() for scan in hidden.scans}
    assert len(stems) == 2, "two redacted reports must not overwrite each other"


def test_a_redacted_account_does_not_name_its_accept_file():
    scan = scanned("production", "1" * 12, outcome())
    scan = replace(scan, result=replace(scan.result, accept_file="./production.toml"))
    assert "production" not in scan.redact(1).result.to_json()
