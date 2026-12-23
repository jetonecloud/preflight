"""End-to-end tests for `preflight history`."""

from __future__ import annotations

import json
from datetime import timedelta

from test_cli_diff import invoke, write
from test_compare import EARLIER, export, item

CHECK = "unattached-ebs-volumes"
A, B = item(resource="vol-0aaa"), item(resource="vol-0bbb", monthly=10.0, severity="high")


def scans(directory, *each, checks=None, **extra):
    """One export a week, each with the findings given."""
    for number, findings in enumerate(each):
        when = EARLIER + timedelta(days=7 * number)
        status = (checks or {}).get(number, "ran")
        data = export(list(findings), when=when, checks={CHECK: status}, **extra)
        account = data["account"]["id"]
        write(directory / f"preflight-report-{account}-{when:%Y%m%d-%H%M%S}.json", data)
    return directory


def words(result):
    return " ".join(result.stderr.split())


def test_shows_every_scan_and_what_has_been_open_longest(tmp_path):
    result = invoke("history", "--in", scans(tmp_path, [A], [A, B], [B]))
    assert result.exit_code == 0, result.stderr
    text = words(result)
    assert "3 scans over 14 days" in text
    assert "$40/month fixed" in text
    assert "$40/month open at the first scan, $10/month now" in text
    assert "2026-11-01" in text and "2026-11-15" in text
    assert "Open longest" in text and "vol-0bbb" in text and "7 days" in text
    assert "Came back" not in text and "Not looked for" not in text
    assert result.stdout == "", "nothing to pipe unless asked"


def test_says_what_came_back(tmp_path):
    text = words(invoke("history", "--in", scans(tmp_path, [A], [], [A])))
    assert "Came back" in text
    assert "gone on 2026-11-08, back since 2026-11-15" in text


def test_an_age_nobody_can_vouch_for_is_a_minimum(tmp_path):
    assert "at least 7 days" in words(invoke("history", "--in", scans(tmp_path, [A], [A])))


def test_a_scan_that_didnt_look_is_pointed_out(tmp_path):
    result = invoke("history", "--in", scans(tmp_path, [A], [], checks={1: "skipped"}))
    text = words(result)
    assert "Not looked for" in text
    assert "1 finding the latest scan didn't look for" in text
    assert "$0.00/month fixed" in text


def test_last_hides_rows_but_counts_them(tmp_path):
    result = invoke("history", "--last", "1", "--in", scans(tmp_path, [A], [A], [A]))
    text = words(result)
    assert "2026-11-01" not in text
    assert "2 earlier scans not shown" in text
    assert "at least 14 days" in text


def test_a_long_list_is_cut_and_says_so(tmp_path):
    many = [item(resource=f"vol-{number:04d}") for number in range(13)]
    text = words(invoke("history", "--in", scans(tmp_path, many, many)))
    assert "And 3 more." in text


def test_nothing_open_and_nothing_priced(tmp_path):
    free = item(monthly=None)
    text = words(invoke("history", "--in", scans(tmp_path, [free], [])))
    assert "Nothing is open in the latest scan." in text
    assert "$" not in text


def test_json_on_stdout_is_clean(tmp_path):
    result = invoke("history", "--json", "--in", scans(tmp_path, [A], [A, B]))
    data = json.loads(result.stdout)
    assert [scan["new"] for scan in data["scans"]] == [0, 1]
    assert data["summary"]["open"] == 2


def test_account_picks_one_of_several(tmp_path):
    scans(tmp_path, [A], [A])
    scans(tmp_path, [B], [B], [B], account="210987654321")
    assert "3 scans" in words(invoke("history", "--in", tmp_path))
    result = invoke("history", "--in", tmp_path, "--account", "123456789012")
    assert "2 scans" in words(result)
    assert "vol-0bbb" not in result.stderr


def test_one_scan_exits_2_with_a_hint(tmp_path):
    result = invoke("history", "--in", scans(tmp_path, [A]))
    assert result.exit_code == 2
    assert "Only one scan" in result.stderr
    assert "A history needs two or more" in result.stderr
