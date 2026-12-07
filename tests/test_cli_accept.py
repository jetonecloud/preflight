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
