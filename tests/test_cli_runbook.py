"""End-to-end tests for `preflight runbook`."""

from __future__ import annotations

import json

import pytest
from test_cli_diff import invoke

from preflight import demo
from preflight.core import report


@pytest.fixture
def scanned(tmp_path):
    """A directory with the sample account's export in it."""
    report.write(demo.build(), tmp_path)
    return tmp_path


def words(result):
    return " ".join(result.stderr.split())


def runbooks(directory):
    return sorted(directory.glob("preflight-runbook-*.md"))


def test_writes_a_file_and_says_what_is_in_it(scanned, tmp_path):
    out = tmp_path / "new"
    result = invoke("runbook", "--in", scanned, "--out", out)
    assert result.exit_code == 0, result.stderr
    (path,) = runbooks(out)
    assert path.read_text().startswith("# Runbook: account `123456789012`")
    said = words(result)
    assert "with commands to run" in said
    assert "can't be undone" in said
    assert "run none of it" in said
    assert "Sample data" in said
    assert result.stdout == ""


def test_the_export_it_reads_can_be_named(scanned, tmp_path):
    (export,) = scanned.glob("preflight-report-*.json")
    result = invoke("runbook", "--scan", export, "--out", tmp_path / "new")
    assert result.exit_code == 0 and runbooks(tmp_path / "new")
    assert invoke("runbook", "--scan", export, "--in", scanned).exit_code == 2


def test_print_and_json_go_to_stdout_and_write_nothing(scanned):
    printed = invoke("runbook", "--in", scanned, "--print", "idle-nat-gateways")
    assert "aws ec2 delete-nat-gateway" in printed.stdout
    assert "aws ec2 delete-volume" not in printed.stdout
    data = json.loads(invoke("runbook", "--in", scanned, "--json").stdout)
    assert data["schema_version"] == 1 and data["findings"]
    assert runbooks(scanned) == []


def test_commands_arrive_whole_however_narrow_the_terminal(scanned, monkeypatch):
    monkeypatch.setenv("COLUMNS", "40")
    printed = invoke("runbook", "--in", scanned, "--print").stdout
    from preflight.core.export import load
    from preflight.runbook.document import build, markdown

    (export,) = scanned.glob("preflight-report-*.json")
    assert printed == markdown(build(load(export)))


def test_severity(scanned):
    data = json.loads(invoke("runbook", "--in", scanned, "--json", "--severity", "HIGH").stdout)
    assert {finding["severity"] for finding in data["findings"]} == {"high"}
    result = invoke("runbook", "--in", scanned, "--severity", "awful")
    assert result.exit_code == 2 and "high, medium or low" in words(result)


@pytest.mark.parametrize(
    "arguments",
    [("--print", "--json"), ("--print", "--out", "x"), ("--json", "--out", "x"), ("nonesuch",)],
)
def test_what_makes_no_sense_is_refused(scanned, arguments):
    assert invoke("runbook", "--in", scanned, *arguments).exit_code == 2
    assert runbooks(scanned) == []


def test_a_redacted_scan_is_refused(tmp_path):
    export = report.write(demo.build().redact(), tmp_path)
    result = invoke("runbook", "--scan", export)
    assert result.exit_code == 2 and "redacted" in words(result)


def test_nowhere_to_read_from(tmp_path):
    assert invoke("runbook", "--in", tmp_path).exit_code == 2


def test_it_never_asks_for_credentials_or_a_client(scanned, monkeypatch):
    import boto3

    def refuse(*args, **kwargs):
        raise AssertionError("a runbook is written from a file")

    monkeypatch.setattr(boto3.session.Session, "client", refuse)
    assert invoke("runbook", "--in", scanned, "--print").exit_code == 0
