"""The accept file: reading it, matching it against a scan, and editing it.

An acceptance is somebody's decision written down, so the things worth
protecting are that a typo stops the scan rather than quietly accepting
nothing, that a date really does run out, and that editing the file never
loses what a person wrote in it.
"""

from __future__ import annotations

import json
from datetime import date

import pytest
from test_report import finding, outcome, result

from preflight.core import accept
from preflight.core.accept import Acceptance, AcceptError
from preflight.modules.cost import COST

TODAY = date(2026, 12, 7)
VOLUME = "cost/unattached-ebs-volumes/us-east-1/vol-0aaa1111bbbb2222a"


def entry(pattern=VOLUME, reason="Kept for the audit.", **kwargs):
    return Acceptance(pattern, reason, **kwargs)


def applied(findings, entries, **kwargs):
    kwargs.setdefault("today", TODAY)
    kwargs.setdefault("regions", ("us-east-1",))
    return accept.apply([outcome(findings)], entries, **kwargs)


# --- reading ----------------------------------------------------------------


def test_an_entry_is_read_with_everything_it_says():
    (read,) = accept.parse(
        f'[[accept]]\nfinding = "{VOLUME}"\nreason = "Kept for the audit."\n'
        'until = 2027-03-01\nby = "maya"\n'
    )
    assert read == Acceptance(VOLUME, "Kept for the audit.", date(2027, 3, 1), "maya")


def test_a_quoted_date_is_a_date_too():
    (read,) = accept.parse(
        f'[[accept]]\nfinding = "{VOLUME}"\nreason = "x"\nuntil = "2027-03-01"\n'
    )
    assert read.until == date(2027, 3, 1)


def test_an_empty_file_accepts_nothing():
    assert accept.parse("# nothing yet\n") == ()


@pytest.mark.parametrize(
    ("text", "says"),
    [
        ("[[accept]\n", "isn't valid TOML"),
        (f'[[accept]]\nfinding = "{VOLUME}"\n', "has no reason"),
        (f'[[accept]]\nfinding = "{VOLUME}"\nreason = "  "\n', "has no reason"),
        ('[[accept]]\nreason = "x"\n', "doesn't say which finding"),
        (f'[[accept]]\nfinding = "{VOLUME}"\nreason = "x"\nuntill = 2027-03-01\n', "'untill'"),
        (f'[[accept]]\nfinding = "{VOLUME}"\nreason = "x"\nuntil = "soon"\n', "isn't a date"),
        (f'[[accept]]\nfinding = "{VOLUME}"\nreason = "x"\nuntil = 2027\n', "isn't a date"),
        ('[accept]\nfinding = "x"\n', "list of entries"),
        ('[[acept]]\nfinding = "x"\n', "'acept'"),
    ],
)
def test_a_file_that_cant_be_meant_is_refused(text, says):
    with pytest.raises(AcceptError) as raised:
        accept.parse(text)
    assert says in raised.value.message


def test_a_missing_file_says_so(tmp_path):
    with pytest.raises(AcceptError, match="Couldn't read"):
        accept.load(tmp_path / "nope.toml")


# --- matching ---------------------------------------------------------------


def test_an_exact_id_matches_only_that_finding():
    assert entry().matches(VOLUME)
    assert not entry().matches(VOLUME + "b")


def test_a_star_stands_for_anything_and_a_question_mark_for_one_character():
    assert entry("cost/unattached-ebs-volumes/*").matches(VOLUME)
    assert entry("cost/*/us-east-1/vol-0aaa1111bbbb2222?").matches(VOLUME)
    assert not entry("security/*").matches(VOLUME)


def test_brackets_in_a_pattern_are_just_brackets():
    assert entry("cost/x/us-east-1/data[1]*").matches("cost/x/us-east-1/data[1]-old")
    assert not entry("cost/x/us-east-1/data[1]*").matches("cost/x/us-east-1/data1-old")


def test_the_day_named_is_the_last_day_it_holds():
    until = entry(until=TODAY)
    assert not until.expired(TODAY)
    assert until.expired(date(2026, 12, 8))
    assert not entry().expired(date(2099, 1, 1)), "no date, no end"


# --- applying ---------------------------------------------------------------


def test_an_accepted_finding_leaves_the_outcome_and_is_kept_with_its_reason():
    kept = finding(resource_id="vol-0bbb")
    result = applied([finding(), kept], [entry()])

    (after,) = result.outcomes
    assert after.findings == (kept,)
    assert after.accepted == 1
    (taken,) = result.accepted
    assert taken.finding.id == VOLUME
    assert taken.acceptance.reason == "Kept for the audit."
    assert not result.lapsed and not result.unused


def test_a_check_with_only_accepted_findings_is_not_called_clear():
    (after,) = applied([finding()], [entry()]).outcomes
    assert not after.findings
    assert not after.clean


def test_nothing_accepted_leaves_the_outcomes_alone():
    before = outcome([finding()])
    result = accept.apply([before], [], today=TODAY)
    assert result.outcomes == (before,)


def test_an_acceptance_that_ran_out_puts_the_finding_back_and_says_so():
    result = applied([finding()], [entry(until=date(2026, 11, 1))])

    (after,) = result.outcomes
    (back,) = after.findings
    assert back.id == VOLUME
    assert back.evidence[-1] == (
        'Accepted until 1 November 2026 ("Kept for the audit."). That date has passed.'
    )
    assert after.accepted == 0
    assert not result.accepted
    assert [item.finding.id for item in result.lapsed] == [VOLUME]


def test_an_entry_in_date_wins_over_one_that_ran_out():
    old = entry(until=date(2026, 1, 1))
    renewed = entry("cost/*", reason="Renewed.")
    result = applied([finding()], [old, renewed])
    assert [item.acceptance.reason for item in result.accepted] == ["Renewed."]
    assert not result.lapsed


def test_an_entry_that_matched_nothing_is_reported_when_the_scan_looked():
    gone = entry("cost/unattached-ebs-volumes/us-east-1/vol-0gone")
    assert applied([finding()], [gone]).unused == (gone,)


def test_an_entry_the_scan_couldnt_have_matched_is_left_alone():
    elsewhere = entry("cost/unattached-ebs-volumes/eu-west-1/vol-0gone")
    other_check = entry("security/root-account/global/123456789012")
    wildcard = entry("cost/*/us-east-1/vol-0gone")
    malformed = entry("vol-0gone")
    result = applied([finding()], [elsewhere, other_check, wildcard, malformed])
    assert result.unused == ()


def test_an_entry_for_a_check_that_was_skipped_isnt_called_unused():
    skipped = outcome(status="skipped", reason="the role can't call ec2:DescribeVolumes")
    result = accept.apply([skipped], [entry()], today=TODAY, regions=("us-east-1",))
    assert result.unused == ()


def test_a_global_finding_is_looked_for_whatever_the_regions():
    check = COST.checks[0].key
    gone = entry(f"cost/{check}/global/123456789012")
    assert applied([], [gone], regions=("eu-west-1",)).unused == (gone,)


# --- writing ----------------------------------------------------------------


def test_the_first_entry_creates_the_file_with_its_explanation(tmp_path):
    path = tmp_path / "preflight.toml"
    accept.add(path, entry(until=date(2027, 3, 1), by="maya"))

    text = path.read_text()
    assert text.startswith("# Findings this account has decided to live with")
    assert accept.load(path) == (entry(until=date(2027, 3, 1), by="maya"),)


def test_awkward_reasons_survive_the_round_trip(tmp_path):
    path = tmp_path / "preflight.toml"
    reason = 'She said "keep it" \\ until Q2 — naïve, but fine\tfor now'
    accept.add(path, entry(reason=reason))
    assert accept.load(path)[0].reason == reason


def test_adding_keeps_what_was_already_written(tmp_path):
    path = tmp_path / "preflight.toml"
    path.write_text(f'# ours\n[[accept]]\nfinding = "{VOLUME}"  # the old disk\nreason = "x"')
    accept.add(path, entry("security/*", reason="y"))

    text = path.read_text()
    assert "# ours" in text and "# the old disk" in text
    assert [item.finding for item in accept.load(path)] == [VOLUME, "security/*"]


def test_the_same_finding_isnt_accepted_twice(tmp_path):
    path = tmp_path / "preflight.toml"
    accept.add(path, entry())
    with pytest.raises(AcceptError, match="already accepted"):
        accept.add(path, entry(reason="again"))


def test_a_broken_file_is_not_appended_to(tmp_path):
    path = tmp_path / "preflight.toml"
    path.write_text("[[accept]\n")
    with pytest.raises(AcceptError):
        accept.add(path, entry())
    assert path.read_text() == "[[accept]\n"


def test_removing_takes_one_entry_and_leaves_the_rest_as_written(tmp_path):
    path = tmp_path / "preflight.toml"
    accept.add(path, entry())
    accept.add(path, entry("security/*", reason="y"))
    with path.open("a") as handle:
        handle.write('\n# the bucket\n[[accept]]\nfinding = "s3/*"\nreason = "z"\n')

    assert accept.remove(path, "security/*") == 1

    text = path.read_text()
    assert text.startswith("# Findings this account")
    assert "# the bucket" in text
    assert [item.finding for item in accept.load(path)] == [VOLUME, "s3/*"]


def test_a_comment_above_the_next_entry_stays_with_it(tmp_path):
    path = tmp_path / "preflight.toml"
    path.write_text(
        f'[[accept]]\nfinding = "{VOLUME}"\nreason = "x"\n\n'
        '# the bucket\n[[accept]]\nfinding = "s3/*"\nreason = "z"\n'
    )
    accept.remove(path, VOLUME)
    assert path.read_text().lstrip().startswith("# the bucket")


def test_removing_something_that_isnt_there_changes_nothing(tmp_path):
    path = tmp_path / "preflight.toml"
    accept.add(path, entry())
    before = path.read_text()
    assert accept.remove(path, "nope") == 0
    assert path.read_text() == before


# --- the scan it's applied to -------------------------------------------------


def scan(findings, entries, **kwargs):
    return result([outcome(findings)]).accepting(entries, source="./preflight.toml", **kwargs)


def test_an_accepted_finding_stops_counting():
    report = scan([finding(monthly=40.0), finding(resource_id="vol-0bbb", monthly=5.0)], [entry()])

    assert [item.resource.id for item in report.findings] == ["vol-0bbb"]
    assert report.monthly_usd == 5.0
    assert report.by_severity == {"high": 0, "medium": 0, "low": 1}
    assert [item.finding.id for item in report.accepted] == [VOLUME]
    assert report.accepted_monthly_usd == 40.0


def test_an_accepted_finding_doesnt_take_one_of_the_first_three_places():
    findings = [finding(resource_id=f"vol-{n}", monthly=float(n)) for n in range(1, 5)]
    report = scan(findings, [entry("cost/*/us-east-1/vol-4")])
    assert [item.resource.id for item in report.headline] == ["vol-3", "vol-2", "vol-1"]


def test_the_date_is_judged_on_the_day_of_the_scan_not_the_day_its_read():
    # NOW, when the test scan finished, is 15 June 2026.
    held = scan([finding()], [entry(until=date(2026, 6, 15))])
    assert held.accepted and not held.findings
    ran_out = scan([finding()], [entry(until=date(2026, 6, 14))])
    assert ran_out.findings and ran_out.lapsed and not ran_out.accepted


def test_the_export_keeps_what_was_accepted_and_why():
    gone = entry("cost/unattached-ebs-volumes/us-east-1/vol-0gone", reason="Old.")
    old = entry("cost/*/us-east-1/vol-0ccc", until=date(2026, 1, 1))
    report = scan(
        [finding(), finding(resource_id="vol-0bbb"), finding(resource_id="vol-0ccc")],
        [entry(until=date(2027, 3, 1), by="maya"), gone, old],
    )
    data = json.loads(report.to_json())

    assert data["summary"]["findings"] == 2
    assert data["summary"]["accepted"] == 1
    assert {item["id"] for item in data["findings"]} == {
        "cost/unattached-ebs-volumes/us-east-1/vol-0bbb",
        "cost/unattached-ebs-volumes/us-east-1/vol-0ccc",
    }
    (kept,) = data["accepted"]
    assert kept["id"] == VOLUME
    assert kept["estimated_monthly_savings_usd"] == 40.0
    assert kept["accepted"] == {
        "finding": VOLUME,
        "reason": "Kept for the audit.",
        "until": "2027-03-01",
        "by": "maya",
    }
    assert data["acceptances"]["file"] == "./preflight.toml"
    assert [item["finding"] for item in data["acceptances"]["unused"]] == [gone.finding]
    (lapsed,) = data["acceptances"]["lapsed"]
    assert lapsed["id"].endswith("vol-0ccc") and lapsed["until"] == "2026-01-01"
    assert data["checks"][0]["accepted"] == 1


def test_a_scan_with_no_accept_file_exports_the_same_shape():
    data = json.loads(result([outcome([finding()])]).to_json())
    assert data["accepted"] == []
    assert data["acceptances"] == {"file": None, "lapsed": [], "unused": []}
    assert data["summary"]["accepted"] == 0


def test_redaction_reaches_what_was_accepted():
    report = scan(
        [finding()],
        [entry(reason="vol-0aaa1111bbbb2222a is ops@example.com's, in 123456789012", by="maya")],
    ).redact()

    (kept,) = report.accepted
    text = report.to_json()
    assert "vol-0aaa1111bbbb2222a" not in text
    assert "ops@example.com" not in text
    assert "123456789012" not in text
    assert "maya" not in text
    assert (
        kept.acceptance.finding == kept.finding.id == "cost/unattached-ebs-volumes/us-east-1/vol-1"
    )
    assert kept.acceptance.reason == "vol-1 is person-1's, in <account>"
