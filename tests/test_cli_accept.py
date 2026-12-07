"""Accepting a finding, end to end: the scan that reads the file, and the
command that writes it.

AWS is the demo account, as in `test_cli_audit.py`.
"""

from __future__ import annotations

import json

import pytest
from conftest import NOW
from typer.testing import CliRunner

from preflight import demo
from preflight.cli import app
from preflight.core import session as session_module

ENV = {"COLUMNS": "200", "TERM": "dumb", "NO_COLOR": "1"}
ROLE = "arn:aws:iam::123456789012:role/PreflightReadOnlyRole"
VOLUME = "cost/unattached-ebs-volumes/us-east-1/vol-0a1b2c3d4e5f60001"

runner = CliRunner()


def invoke(*args, **kwargs):
    return runner.invoke(app, [str(arg) for arg in args], env=ENV, **kwargs)


@pytest.fixture
def workdir(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    return tmp_path


@pytest.fixture(autouse=True)
def sample_account(monkeypatch):
    monkeypatch.setattr(session_module, "open_session", lambda **kwargs: demo.DemoSession(NOW))


def accept_file(directory, *entries, name="preflight.toml"):
    path = directory / name
    path.write_text(
        "".join(
            f'[[accept]]\nfinding = "{finding}"\nreason = "{reason}"\n\n'
            for finding, reason in entries
        ),
        encoding="utf-8",
    )
    return path


def export(directory):
    (path,) = directory.glob("preflight-report-*.json")
    return json.loads(path.read_text(encoding="utf-8"))


def scan(*args):
    return invoke("scan", "--role-arn", ROLE, "--yes", *args)


# --- the scan reads it ------------------------------------------------------


def test_a_scan_sets_aside_what_the_file_in_this_directory_accepts(workdir):
    scan("--out", workdir / "before")
    before = export(workdir / "before")
    assert VOLUME in {item["id"] for item in before["findings"]}

    accept_file(workdir, (VOLUME, "Kept until the audit is over."))
    result = scan("--out", workdir / "after")
    assert result.exit_code == 0, result.stderr
    after = export(workdir / "after")

    assert VOLUME not in {item["id"] for item in after["findings"]}
    assert [item["id"] for item in after["accepted"]] == [VOLUME]
    assert after["summary"]["findings"] == before["summary"]["findings"] - 1
    assert (
        after["summary"]["estimated_monthly_savings_usd"]
        < before["summary"]["estimated_monthly_savings_usd"]
    )
    assert after["acceptances"]["file"] == "./preflight.toml"
    assert "Accepted: Kept until the audit is over." in result.stderr
    assert "1 more was accepted in ./preflight.toml" in result.stderr


def test_the_plan_says_the_file_is_in_play_before_anything_is_read(workdir):
    accept_file(workdir, (VOLUME, "Kept."), ("security/*", "Later."))
    stderr = scan().stderr
    assert "./preflight.toml accepts 2 findings" in stderr
    assert stderr.index("accepts 2 findings") < stderr.index("Estimated saving")


def test_no_accept_counts_everything(workdir):
    accept_file(workdir, (VOLUME, "Kept."))
    result = scan("--no-accept")
    data = export(workdir)
    assert VOLUME in {item["id"] for item in data["findings"]}
    assert data["accepted"] == []
    assert "accepts" not in result.stderr


def test_the_file_can_live_somewhere_else(workdir):
    path = accept_file(workdir, (VOLUME, "Kept."), name="decisions.toml")
    scan("--accept-file", path)
    assert [item["id"] for item in export(workdir)["accepted"]] == [VOLUME]


def test_a_named_file_that_isnt_there_stops_the_scan(workdir):
    result = scan("--accept-file", workdir / "nope.toml")
    assert result.exit_code == 2
    assert "There's no accept file at" in result.stderr
    assert list(workdir.glob("preflight-report-*")) == []


def test_a_file_with_a_typo_in_it_stops_the_scan_before_it_reads_anything(workdir):
    (workdir / "preflight.toml").write_text(f'[[accept]]\nfinding = "{VOLUME}"\n')
    result = scan()
    assert result.exit_code == 2
    assert "has no reason" in result.stderr
    assert "Account 123456789012" not in result.stderr


def test_both_flags_at_once_are_refused(workdir):
    path = accept_file(workdir, (VOLUME, "Kept."))
    result = scan("--accept-file", path, "--no-accept")
    assert result.exit_code == 2


def test_an_entry_that_matched_nothing_is_pointed_out(workdir):
    accept_file(workdir, ("cost/unattached-ebs-volumes/us-east-1/vol-0gone", "Old disk."))
    result = scan()
    assert "but not found by this scan" in result.stderr
    assert "vol-0gone - Old disk." in result.stderr


def test_a_redacted_scan_redacts_what_was_accepted_too(workdir):
    accept_file(workdir, (VOLUME, "vol-0a1b2c3d4e5f60001 is kept."))
    scan("--redact")
    (path,) = workdir.glob("preflight-report-*.json")
    text = path.read_text(encoding="utf-8")
    assert "vol-0a1b2c3d4e5f60001" not in text
    assert json.loads(text)["summary"]["accepted"] == 1


def test_the_flags_mean_nothing_when_generating_a_role(workdir):
    result = invoke("scan", "--modules", "cost", "--print", "--no-accept")
    assert result.exit_code == 0
    assert "--no-accept only applies to a scan" in result.stderr


# --- the command writes it ----------------------------------------------------


def accepted(directory, name="preflight.toml"):
    from preflight.core import accept

    return accept.load(directory / name)


def test_accepting_by_part_of_the_id_writes_the_whole_one(workdir):
    scan()
    result = invoke("accept", "vol-0a1b2c3d4e5f60001", "--reason", "Kept for the audit.")
    assert result.exit_code == 0, result.stderr

    (entry,) = accepted(workdir)
    assert entry.finding == VOLUME
    assert entry.reason == "Kept for the audit."
    assert entry.until is None
    assert f"Accepted {VOLUME}" in result.stderr
    assert "Written to ./preflight.toml" in result.stderr


def test_the_next_scan_honours_what_was_accepted(workdir):
    scan("--out", workdir / "first")
    invoke("accept", VOLUME, "-r", "Kept.", "--in", workdir / "first")
    scan("--out", workdir / "second")
    assert [item["id"] for item in export(workdir / "second")["accepted"]] == [VOLUME]


def test_a_date_and_a_name_are_written_with_it(workdir):
    scan()
    invoke("accept", VOLUME, "-r", "Kept.", "--until", "2099-03-01", "--by", "maya")
    (entry,) = accepted(workdir)
    assert entry.until.isoformat() == "2099-03-01"
    assert entry.by == "maya"


def test_days_count_from_today(workdir):
    from datetime import UTC, datetime, timedelta

    scan()
    invoke("accept", VOLUME, "-r", "Kept.", "--days", "90")
    (entry,) = accepted(workdir)
    assert entry.until == datetime.now(UTC).date() + timedelta(days=90)


@pytest.mark.parametrize(
    ("args", "says"),
    [
        (("--until", "2020-01-01"), "has already passed"),
        (("--until", "soon"), "isn't a date"),
        (("--days", "0"), "at least 1"),
        (("--until", "2099-01-01", "--days", "5"), "Give one"),
    ],
)
def test_a_date_that_cant_be_meant_writes_nothing(workdir, args, says):
    scan()
    result = invoke("accept", VOLUME, "-r", "Kept.", *args)
    assert result.exit_code == 2
    assert says in result.stderr
    assert not (workdir / "preflight.toml").exists()


def test_no_reason_and_nobody_to_ask_writes_nothing(workdir):
    scan()
    result = invoke("accept", VOLUME)
    assert result.exit_code == 2
    assert "needs a reason" in result.stderr
    assert not (workdir / "preflight.toml").exists()


def test_something_that_matches_several_findings_is_refused_with_the_list(workdir):
    scan()
    result = invoke("accept", "us-east-1", "-r", "All of it.")
    assert result.exit_code == 2
    assert "matches" in result.stderr and "findings in the latest scan" in result.stderr
    assert VOLUME in result.stderr
    assert not (workdir / "preflight.toml").exists()


def test_something_that_matches_nothing_is_refused(workdir):
    scan()
    result = invoke("accept", "vol-nope", "-r", "x")
    assert result.exit_code == 2
    assert "Nothing in the latest scan matches 'vol-nope'" in result.stderr


def test_a_whole_id_is_taken_as_written_even_with_no_scan_to_check_it_against(workdir):
    target = "bus-factor/admins-one-or-many/global/AdministratorAccess"
    result = invoke("accept", target, "-r", "One-person company.")
    assert result.exit_code == 0, result.stderr
    assert accepted(workdir)[0].finding == target


def test_a_fragment_with_no_scan_to_look_it_up_in_is_refused(workdir):
    result = invoke("accept", "vol-0a1b", "-r", "x")
    assert result.exit_code == 2
    assert "no scan here" in result.stderr


def test_a_pattern_says_how_much_it_covers(workdir):
    scan()
    result = invoke("accept", "cost/unattached-ebs-volumes/*", "-r", "Being migrated.")
    assert result.exit_code == 0, result.stderr
    assert "Matches " in result.stderr and "in the latest scan" in result.stderr
    assert accepted(workdir)[0].finding == "cost/unattached-ebs-volumes/*"


def test_accepting_the_same_finding_twice_is_refused(workdir):
    scan()
    invoke("accept", VOLUME, "-r", "Kept.")
    result = invoke("accept", VOLUME, "-r", "Again.")
    assert result.exit_code == 2
    assert "already accepted" in result.stderr
    assert len(accepted(workdir)) == 1


def test_listing_shows_what_is_accepted_and_what_is_still_open(workdir):
    scan()
    invoke("accept", VOLUME, "-r", "Kept for the audit.", "--by", "maya")
    result = invoke("accept")
    assert result.exit_code == 0, result.stderr

    listing, still_open = result.stderr.split("Open in the latest scan here")
    assert "1 finding accepted in ./preflight.toml" in listing
    assert VOLUME in listing
    assert "Kept for the audit. (by maya)" in listing
    assert VOLUME not in still_open
    assert "cost/idle-nat-gateways/" in still_open


def test_listing_says_when_an_entry_has_run_out(workdir):
    accept_file(workdir, (VOLUME, "Kept."))
    with (workdir / "preflight.toml").open("a") as handle:
        handle.write('[[accept]]\nfinding = "security/*"\nreason = "Later."\nuntil = 2020-01-01\n')
    result = invoke("accept")
    assert "That date has passed, so it counts again." in result.stderr


def test_listing_with_nothing_at_all_says_how_to_start(workdir):
    result = invoke("accept")
    assert result.exit_code == 0
    assert "Nothing is accepted yet" in result.stderr
    assert 'preflight accept <finding> --reason "..."' in result.stderr


def test_removing_takes_the_entry_out(workdir):
    scan()
    invoke("accept", VOLUME, "-r", "Kept.")
    invoke("accept", "security/*", "-r", "Later.")
    result = invoke("accept", "--remove", "vol-0a1b2c3d4e5f60001")
    assert result.exit_code == 0, result.stderr
    assert f"{VOLUME} is no longer accepted" in result.stderr
    assert [entry.finding for entry in accepted(workdir)] == ["security/*"]


def test_removing_what_isnt_accepted_says_so(workdir):
    accept_file(workdir, (VOLUME, "Kept."))
    result = invoke("accept", "--remove", "vol-nope")
    assert result.exit_code == 2
    assert "Nothing in ./preflight.toml accepts 'vol-nope'" in result.stderr


def test_a_broken_file_is_reported_not_overwritten(workdir):
    (workdir / "preflight.toml").write_text("[[accept]\n")
    result = invoke("accept", "a/b/c/d", "-r", "x")
    assert result.exit_code == 2
    assert "isn't valid TOML" in result.stderr
    assert (workdir / "preflight.toml").read_text() == "[[accept]\n"


def test_another_file_can_be_named(workdir):
    result = invoke("accept", "a/b/c/d", "-r", "x", "--file", workdir / "decisions.toml")
    assert result.exit_code == 0, result.stderr
    assert accepted(workdir, "decisions.toml")[0].finding == "a/b/c/d"
