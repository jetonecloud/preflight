"""End-to-end tests for `preflight report`: opening a scan already made."""

from __future__ import annotations

import json
import subprocess
import sys
from dataclasses import replace
from datetime import timedelta

import pytest
from conftest import NOW
from typer.testing import CliRunner

from preflight import demo
from preflight.cli import app
from preflight.core import paper
from preflight.core import report as report_module

ENV = {"COLUMNS": "200", "TERM": "dumb", "NO_COLOR": "1"}

runner = CliRunner()


@pytest.fixture(scope="module")
def sample():
    return replace(demo.build(now=NOW), started_at=NOW, finished_at=NOW)


@pytest.fixture
def workdir(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    return tmp_path


def invoke(*args):
    return runner.invoke(app, ["report", *(str(arg) for arg in args)], env=ENV)


def scanned(sample, directory, *, days=0, account=None, name=None):
    """An export of the sample, as if scanned `days` later, or of another account."""
    when = NOW + timedelta(days=days)
    who = replace(sample.account, id=account or sample.account.id, name=name)
    return report_module.write(
        replace(sample, started_at=when, finished_at=when, account=who), directory
    )


def test_prints_the_report_again(workdir, sample):
    path = scanned(sample, workdir)
    result = invoke(path)
    assert result.exit_code == 0, result.stderr
    assert f"{len(sample.findings)} findings" in result.stderr
    assert sample.findings[0].title in result.stderr
    assert "How these numbers were worked out" in result.stderr
    assert "No AWS calls were made" in result.stderr
    assert list(workdir.iterdir()) == [path], "printing it writes nothing"


def test_the_pdf_is_the_one_the_scan_would_have_written(workdir, sample):
    path = scanned(sample, workdir)
    result = invoke(path, "--pdf", "--out", workdir / "board")
    assert result.exit_code == 0, result.stderr
    written = workdir / "board" / f"{path.stem}.pdf"
    assert written.read_bytes() == paper.build(sample)
    assert written.name in result.stderr


def test_with_nothing_named_it_opens_the_newest(workdir, sample):
    scanned(sample, workdir / "audits")
    newest = scanned(sample, workdir / "audits", days=7)
    result = invoke("--in", workdir / "audits")
    assert result.exit_code == 0, result.stderr
    assert f"Opening ./audits/{newest.name}, scanned 2026-06-22" in result.stderr


def test_account_picks_among_several(workdir, sample):
    wanted = scanned(sample, workdir, name="production")
    scanned(sample, workdir, days=1, account="210987654321", name="staging")
    result = invoke("--account", "production")
    assert result.exit_code == 0, result.stderr
    assert wanted.name in result.stderr


def test_an_account_with_no_scan_lists_the_ones_there_are(workdir, sample):
    scanned(sample, workdir, name="production")
    result = invoke("--account", "sandbox")
    assert result.exit_code == 2
    assert "There are scans of: production" in result.stderr


def test_an_empty_directory_says_what_to_do(workdir):
    result = invoke()
    assert result.exit_code == 2
    assert "No Preflight exports" in result.stderr
    assert "--in" in result.stderr


@pytest.mark.parametrize("flag", ["--in", "--account"])
def test_naming_one_and_looking_for_one_is_refused(workdir, sample, flag):
    result = invoke(scanned(sample, workdir), flag, "somewhere")
    assert result.exit_code == 2
    assert f"{flag} finds the export to open" in result.stderr


def test_two_formats_are_refused(workdir, sample):
    result = invoke(scanned(sample, workdir), "--pdf", "--terminal")
    assert result.exit_code == 2
    assert "ask for different things" in result.stderr


def test_a_file_that_is_not_an_export_exits_2(workdir):
    path = workdir / "package.json"
    path.write_text(json.dumps({"name": "app"}), encoding="utf-8")
    result = invoke(path)
    assert result.exit_code == 2
    assert "isn't a Preflight export" in result.stderr


def test_a_directory_it_cannot_write_to_is_said_plainly(workdir, sample):
    path = scanned(sample, workdir)
    result = invoke(path, "--pdf", "--out", path)
    assert result.exit_code == 1
    assert "Couldn't write" in result.stderr


def test_it_never_loads_an_aws_sdk(workdir, sample):
    """It reads a file. There's nothing to sign in to."""
    path = scanned(sample, workdir)
    script = (
        "import sys\n"
        "from typer.testing import CliRunner\n"
        "from preflight.cli import app\n"
        f"assert CliRunner().invoke(app, ['report', {str(path)!r}, '--pdf']).exit_code == 0\n"
        "print(any(m.split('.')[0] in {'boto3', 'botocore'} for m in sys.modules))"
    )
    done = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, check=True, cwd=workdir
    )
    assert done.stdout.strip() == "False"


def test_a_scan_says_how_to_get_the_pdf_later(workdir):
    result = runner.invoke(app, ["demo", "--out", str(workdir)], env=ENV)
    (path,) = workdir.glob("*.json")
    assert f"preflight report ./{path.name} --pdf" in result.stderr
