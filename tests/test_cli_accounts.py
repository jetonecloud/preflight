"""`preflight scan --accounts`, end to end, against copies of the demo account.

What's worth protecting: one account that fails doesn't take the others with
it, and is never left out quietly; and no account is counted twice.
"""

from __future__ import annotations

import json
from dataclasses import replace

import pytest
from conftest import NOW
from typer.testing import CliRunner

from preflight import demo
from preflight.cli import app
from preflight.core import aws
from preflight.core import session as session_module

ENV = {"COLUMNS": "200", "TERM": "dumb", "NO_COLOR": "1"}
IDS = {"production": "1" * 12, "staging": "2" * 12, "twin": "1" * 12}

FILE = """
[[account]]
name = "production"
role_arn = "arn:aws:iam::111111111111:role/PreflightReadOnlyRole"
external_id = "abc123"
regions = ["us-east-1"]

[[account]]
name = "staging"
profile = "staging"
"""

runner = CliRunner()


def invoke(*args, **kwargs):
    return runner.invoke(app, ["scan", "--accounts", "accounts.toml", *args], env=ENV, **kwargs)


@pytest.fixture
def workdir(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "accounts.toml").write_text(FILE, encoding="utf-8")
    return tmp_path


@pytest.fixture
def opened(monkeypatch):
    """Every account is the demo one under its own ID; `denied` won't have us."""
    calls = []

    def fake_open_session(**kwargs):
        calls.append(kwargs)
        name = kwargs["profile"] or "production"
        if name == "denied":
            raise aws.CredentialsError("Not allowed in.", "Check the trust policy.")
        session = demo.DemoSession(NOW)
        account = IDS[name]
        arn = f"arn:aws:sts::{account}:assumed-role/PreflightReadOnlyRole/preflight-scan"
        session._identity = replace(session.identity, account_id=account, arn=arn)
        return session

    monkeypatch.setattr(session_module, "open_session", fake_open_session)
    return calls


def add(workdir, text):
    with (workdir / "accounts.toml").open("a", encoding="utf-8") as file:
        file.write(text)


def reports(workdir):
    found = [json.loads(path.read_text()) for path in workdir.glob("preflight-report-*.json")]
    return {data["account"]["name"] or data["account"]["id"]: data for data in found}


def overview(workdir):
    (path,) = workdir.glob("preflight-accounts-*.json")
    return json.loads(path.read_text(encoding="utf-8"))


def test_every_account_gets_a_report_and_they_are_added_up(workdir, opened):
    result = invoke("--yes")
    assert result.exit_code == 0, result.stderr
    each = reports(workdir)
    assert {name: data["account"]["id"] for name, data in each.items()} == {
        "production": "1" * 12,
        "staging": "2" * 12,
    }
    together = overview(workdir)
    assert together["summary"]["findings"] == sum(
        data["summary"]["findings"] for data in each.values()
    )
    assert "2 of 2 read" in result.stderr
    assert "In more than one account" in result.stderr


def test_each_account_is_opened_the_way_its_entry_says(workdir, opened):
    invoke("--yes", "--region", "eu-west-1")
    production, staging = opened
    assert production["role_arn"].endswith("111111111111:role/PreflightReadOnlyRole")
    assert production["external_id"] == "abc123"
    assert staging["profile"] == "staging"
    each = reports(workdir)
    assert each["production"]["scan"]["regions"] == ["us-east-1"], "its own regions win"
    assert each["staging"]["scan"]["regions"] == ["eu-west-1"]


def test_each_report_carries_the_command_for_that_account_alone(workdir, opened):
    invoke("--yes", "--modules", "cost")
    assert reports(workdir)["staging"]["preflight"]["command"] == (
        "preflight scan --modules cost --profile staging"
    )


def test_one_account_that_fails_does_not_stop_the_others(workdir, opened):
    add(workdir, '[[account]]\nname = "sandbox"\nprofile = "denied"\n')
    result = invoke("--yes")
    assert result.exit_code == 1
    assert len(reports(workdir)) == 2
    assert overview(workdir)["not_read"] == [
        {"name": "sandbox", "reason": "Not allowed in.", "hint": "Check the trust policy."}
    ]
    assert "1 account couldn't be read: sandbox." in result.stderr


def test_credentials_that_stop_working_halfway_only_lose_that_account(workdir, opened, monkeypatch):
    from preflight import cli

    real = cli._read_account

    def expiring(session, plan, **kwargs):
        if kwargs["name"] == "production":
            raise aws.CredentialsError("The credentials expired.")
        return real(session, plan, **kwargs)

    monkeypatch.setattr(cli, "_read_account", expiring)
    result = invoke("--yes")
    assert result.exit_code == 1
    assert list(reports(workdir)) == ["staging"]
    assert overview(workdir)["not_read"][0]["name"] == "production"


def test_stopping_halfway_keeps_what_was_read(workdir, opened, monkeypatch):
    from preflight import cli

    real = cli._read_account

    def interrupted(session, plan, **kwargs):
        if kwargs["name"] == "staging":
            raise KeyboardInterrupt
        return real(session, plan, **kwargs)

    monkeypatch.setattr(cli, "_read_account", interrupted)
    result = invoke("--yes")
    assert result.exit_code == 130
    assert list(reports(workdir)) == ["production"]
    assert "Already written: ./preflight-report-111111111111" in result.stderr


def test_two_ways_into_one_account_are_not_counted_twice(workdir, opened):
    add(workdir, '[[account]]\nname = "twin"\nprofile = "twin"\n')
    result = invoke("--yes")
    assert result.exit_code == 1
    assert "It's the same account as production" in result.stderr
    assert len(reports(workdir)) == 2


def test_nothing_is_written_when_no_account_can_be_read(workdir, opened):
    (workdir / "accounts.toml").write_text('[[account]]\nname = "a"\nprofile = "denied"\n')
    result = invoke("--yes")
    assert result.exit_code == 1
    assert "None of the accounts could be read" in result.stderr
    assert reports(workdir) == {}


def test_accepting_in_one_account_does_not_accept_it_in_the_next(workdir, opened):
    entry = '[[accept]]\nfinding = "cost/*"\nreason = "Known."\n'
    (workdir / "known.toml").write_text(entry, encoding="utf-8")
    # The default file is for a scan of one account, and would match in both.
    (workdir / "preflight.toml").write_text(entry, encoding="utf-8")
    add(workdir, 'accept_file = "known.toml"\n')
    result = invoke("--yes")
    each = reports(workdir)
    assert each["staging"]["summary"]["accepted"] > 0
    assert each["production"]["summary"]["accepted"] == 0
    assert "preflight.toml isn't used here" in result.stderr


def test_no_accept_counts_everything_everywhere(workdir, opened):
    (workdir / "known.toml").write_text('[[accept]]\nfinding = "cost/*"\nreason = "Known."\n')
    add(workdir, 'accept_file = "known.toml"\n')
    invoke("--yes", "--no-accept")
    assert overview(workdir)["summary"]["accepted"] == 0


def test_a_missing_accept_file_stops_it_before_aws_is_called(workdir, opened):
    add(workdir, 'accept_file = "missing.toml"\n')
    assert invoke("--yes").exit_code == 2
    assert opened == []


def test_redacted_files_carry_no_name_or_number(workdir, opened):
    assert invoke("--yes", "--redact").exit_code == 0
    paths = list(workdir.glob("preflight-*.json"))
    assert len(paths) == 3
    for path in paths:
        text = path.name + path.read_text(encoding="utf-8")
        for secret in ("1" * 12, "2" * 12, "--profile staging", '"production"', '"staging"'):
            assert secret not in text, path.name


def test_a_pdf_each_and_no_json(workdir, opened):
    assert invoke("--yes", "--pdf", "--no-json").exit_code == 0
    assert len(list(workdir.glob("preflight-report-*.pdf"))) == 2
    assert list(workdir.glob("*.json")) == []


def test_terminal_prints_each_report_before_the_overview(workdir, opened):
    stderr = invoke("--yes", "--terminal", "--modules", "cost").stderr
    assert stderr.count("Everything we found") == 2
    assert stderr.rindex("Everything we found") < stderr.index("All accounts")


def test_saying_no_reads_nothing(workdir, opened, monkeypatch):
    monkeypatch.setattr("preflight.cli._interactive", lambda: True)
    result = invoke(input="n\n")
    assert result.exit_code == 1
    assert "Read 2 accounts now?" in result.output
    assert reports(workdir) == {}


@pytest.mark.parametrize(
    "flags",
    [
        ("--role-arn", "arn:aws:iam::111111111111:role/x"),
        ("--profile", "x"),
        ("--current",),
        ("--external-id", "x"),
        ("--accept-file", "x.toml"),
    ],
)
def test_flags_about_one_account_are_refused(workdir, opened, flags):
    result = invoke(*flags)
    assert result.exit_code == 2
    assert f"{flags[0]} is about one account" in result.stderr
    assert opened == []


def test_a_mistake_in_the_file_stops_it_before_aws_is_called(workdir, opened):
    add(workdir, "regoins = []\n")
    result = invoke("--yes")
    assert result.exit_code == 2
    assert "regoins" in result.stderr
    assert opened == []


def test_markdown_for_each_account(workdir, opened):
    assert invoke("--yes", "--markdown", "--no-json").exit_code == 0
    written = sorted(workdir.glob("preflight-report-*.md"))
    assert len(written) == 2
    assert all(path.read_text(encoding="utf-8").startswith("# Preflight") for path in written)


@pytest.mark.parametrize("flags", [(), ("--no-json",), ("--redact",)])
def test_a_web_page_for_each_account_and_one_over_them(workdir, opened, flags):
    assert invoke("--yes", "--html", *flags).exit_code == 0
    pages = sorted(path.name for path in workdir.glob("preflight-report-*.html"))
    assert len(pages) == 2
    (front,) = workdir.glob("preflight-accounts-*.html")
    text = front.read_text(encoding="utf-8")
    assert all(f'href="./{name}"' in text for name in pages)
    assert ("production" in text) == ("--redact" not in flags)
