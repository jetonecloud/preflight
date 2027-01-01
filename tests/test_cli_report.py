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
from preflight.core import markdown, paper, webpage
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


# --- a copy to share ----------------------------------------------------------


def test_a_redacted_copy_has_no_account_in_it(workdir, sample):
    path = scanned(sample, workdir, name="zenith-production")
    before = path.read_bytes()
    result = invoke(path, "--redact", "--json", "--pdf", "--out", workdir / "share")
    assert result.exit_code == 0, result.stderr
    shared = sorted((workdir / "share").iterdir())
    assert [item.suffix for item in shared] == [".json", ".pdf"]
    for item in shared:
        assert b"123456789012" not in item.read_bytes()
        assert b"zenith" not in item.read_bytes()
        assert "123456789012" not in item.name
    assert path.read_bytes() == before, "the original isn't touched"


def test_a_redacted_report_on_screen_ends_without_the_file_name(workdir, sample):
    result = invoke(scanned(sample, workdir), "--redact")
    assert result.exit_code == 0
    _opening, _, printed = result.stderr.partition("Done.")
    assert "123456789012" not in printed
    assert "Read from a saved scan" in printed
    assert len(list(workdir.iterdir())) == 1


def test_an_export_already_redacted_is_not_redacted_twice(workdir, sample):
    hidden = sample.redact()
    path = report_module.write(hidden, workdir)
    result = invoke(path, "--redact", "--pdf")
    assert result.exit_code == 0, result.stderr
    assert "left as it is" in result.stderr
    assert path.with_suffix(".pdf").read_bytes() == paper.build(hidden)


def test_json_alone_would_only_copy_the_file(workdir, sample):
    result = invoke(scanned(sample, workdir), "--json")
    assert result.exit_code == 2
    assert "Add --redact" in result.stderr


@pytest.mark.parametrize(
    "path, shown", [("./preflight.toml", "./preflight.toml"), ("./acme.toml", "")]
)
def test_an_accept_file_named_after_the_account_goes_too(sample, path, shown):
    assert replace(sample, accept_file=path).redact().accept_file == shown


def test_markdown_is_written_alongside_the_report(workdir, sample):
    path = scanned(sample, workdir)
    result = invoke(path, "--markdown")
    assert result.exit_code == 0, result.stderr
    written = workdir / f"{sample.filename_stem()}.md"
    assert written.read_text(encoding="utf-8") == markdown.build(sample)
    assert f"Markdown, for an issue or a ticket: ./{written.name}" in result.stderr
    assert "How these numbers were worked out" in result.stderr, "the report is still shown"


def test_markdown_goes_with_the_pdf_and_into_out(workdir, sample):
    path = scanned(sample, workdir)
    result = invoke(path, "--markdown", "--pdf", "--out", "shared")
    assert result.exit_code == 0, result.stderr
    names = sorted(item.name for item in (workdir / "shared").iterdir())
    stem = sample.filename_stem()
    assert names == [f"{stem}.md", f"{stem}.pdf"]


def test_redacted_markdown_has_no_account_in_it(workdir, sample):
    path = scanned(sample, workdir)
    result = invoke(path, "--markdown", "--redact")
    assert result.exit_code == 0, result.stderr
    (written,) = workdir.glob("*.md")
    text = written.read_text(encoding="utf-8")
    assert "> **Redacted.**" in text
    assert sample.account.id not in text
    assert sample.account.id not in written.name


def test_the_web_page_is_written_alongside_the_report(workdir, sample):
    path = scanned(sample, workdir)
    result = invoke(path, "--html", "--markdown", "--out", "shared")
    assert result.exit_code == 0, result.stderr
    stem = sample.filename_stem()
    names = sorted(item.name for item in (workdir / "shared").iterdir())
    assert names == [f"{stem}.html", f"{stem}.md"]
    written = workdir / "shared" / f"{stem}.html"
    assert written.read_text(encoding="utf-8") == webpage.build(sample)
    assert f"Web page, to open in a browser: ./shared/{stem}.html" in result.stderr
    assert "How these numbers were worked out" in result.stderr, "the report is still shown"


def test_a_redacted_web_page_has_no_account_in_it(workdir, sample):
    path = scanned(sample, workdir)
    result = invoke(path, "--html", "--redact")
    assert result.exit_code == 0, result.stderr
    (written,) = workdir.glob("*.html")
    assert sample.account.id not in written.read_text(encoding="utf-8")
    assert sample.account.id not in written.name
