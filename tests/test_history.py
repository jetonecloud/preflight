"""Following findings through every scan: ages, fixes, and fixes that didn't hold."""

from __future__ import annotations

import json
from datetime import timedelta

import pytest
from test_compare import EARLIER, export, item

from preflight.core import history
from preflight.core.compare import CompareError, Snapshot

CHECK = "unattached-ebs-volumes"
RAN = {CHECK: "ran"}
A, B = item(resource="vol-0aaa"), item(resource="vol-0bbb", monthly=10.0)


def week(number):
    return EARLIER + timedelta(days=7 * number)


def scan(number, *findings, **extra):
    extra.setdefault("checks", RAN)
    return Snapshot.from_dict(export(list(findings), when=week(number), **extra))


def follow(*scans):
    return history.build(scans)


def track(result, finding):
    return next(track for track in result.tracks if track.id == finding["id"])


def test_age_runs_from_the_scan_that_first_found_it():
    result = follow(scan(0, A), scan(1, A, B), scan(3, A, B))
    old, newer = result.open
    assert (old.id, old.days, old.at_least) == (A["id"], 21, True), "no scan before looked"
    assert (newer.id, newer.days, newer.at_least) == (B["id"], 14, False)
    assert [point.new for point in result.points] == [0, 1, 0]


def test_a_fix_is_dated_and_priced():
    result = follow(scan(0, A, B), scan(1, B), scan(2, B))
    gone = track(result, A)
    assert gone.status == history.FIXED
    assert gone.fixed_at == (week(1),)
    assert gone.days == 7
    assert result.fixed_monthly == 40.0
    assert [point.fixed for point in result.points] == [0, 1, 0]


def test_a_fix_that_didnt_hold_is_said_to_have_come_back():
    result = follow(scan(0, A), scan(1), scan(2, A), scan(3, A))
    (back,) = result.came_back
    assert back.since == week(2), "its clock restarts"
    assert back.fixed_at == (week(1),)
    assert not back.at_least
    assert result.fixed_monthly == 0, "it isn't fixed"
    assert [point.new for point in result.points] == [0, 0, 1, 0]


@pytest.mark.parametrize(
    "blind",
    [
        {"checks": {CHECK: "skipped"}},
        {"checks": {"other": "ran"}},
        {"modules": ("security",)},
        {"regions": ("eu-west-1",)},
    ],
)
def test_a_scan_that_didnt_look_neither_fixes_nor_restarts(blind):
    result = follow(scan(0, A), scan(1, **blind), scan(2, A))
    (still,) = result.open
    assert still.since == week(0)
    assert still.fixed_at == ()
    assert [point.unseen for point in result.points] == [0, 1, 0]
    assert [point.fixed for point in result.points] == [0, 0, 0]


def test_fixed_after_a_scan_that_didnt_look_is_still_fixed():
    """Comparing neighbours alone would miss this one altogether."""
    result = follow(scan(0, A), scan(1, checks={CHECK: "failed"}), scan(2))
    assert track(result, A).fixed_at == (week(2),)
    assert [point.fixed for point in result.points] == [0, 0, 1]


def test_not_looked_for_by_the_latest_scan_is_neither_open_nor_fixed():
    result = follow(scan(0, A), scan(1, checks={CHECK: "skipped"}))
    assert result.open == ()
    assert track(result, A).status == history.UNVERIFIED


def test_a_check_run_for_the_first_time_brings_nothing_new():
    result = follow(scan(0, checks={"other": "ran"}), scan(1, A))
    assert [point.new for point in result.points] == [0, 0]
    assert [point.first_seen for point in result.points] == [0, 1]
    assert track(result, A).at_least


def test_accepting_keeps_the_clock_and_isnt_a_fix():
    result = follow(scan(0, A), scan(1, accepted=[A]), scan(2, A))
    assert [point.fixed for point in result.points] == [0, 0, 0]
    assert result.open[0].since == week(0)
    set_aside = follow(scan(0, A), scan(1, accepted=[A]))
    assert track(set_aside, A).status == history.ACCEPTED
    assert set_aside.open == ()


def test_the_same_age_is_ordered_by_severity_then_money():
    port = item(resource="sg-1", monthly=None, severity="high")
    result = follow(scan(0, B, A, port), scan(1, B, A, port))
    assert [entry.id for entry in result.open] == [port["id"], A["id"], B["id"]]


def test_scans_are_put_in_order():
    forwards, backwards = follow(scan(0, A), scan(1, B)), follow(scan(1, B), scan(0, A))
    assert forwards.to_dict() == backwards.to_dict()


def test_neighbouring_scans_agree_with_a_comparison():
    from preflight.core.compare import compare

    scans = [scan(0, A), scan(1, A, B), scan(2, B, accepted=[A]), scan(3)]
    result = follow(*scans)
    for before, after, point in zip(scans, scans[1:], result.points[1:], strict=False):
        pair = compare(before, after)
        assert (point.fixed, point.new) == (len(pair.fixed), len(pair.new))


def test_the_json_adds_up():
    data = json.loads(follow(scan(0, A), scan(1), scan(2, A, B)).to_json())
    assert data["schema_version"] == history.HISTORY_SCHEMA_VERSION
    assert data["summary"]["scans"] == len(data["scans"]) == 3
    assert data["summary"]["open"] == 2
    assert data["summary"]["came_back"] == 1
    assert data["summary"]["open_monthly_usd"] == 50.0
    assert {entry["id"] for entry in data["findings"]} == {A["id"], B["id"]}


# --- finding the scans ----------------------------------------------------


def save(directory, number, *findings, name=None, **extra):
    data = export(list(findings), when=week(number), checks=RAN, **extra)
    path = directory / f"preflight-report-{name or number}.json"
    path.write_text(json.dumps(data), encoding="utf-8")


def test_reads_the_last_scanned_account_and_counts_a_copy_once(tmp_path):
    save(tmp_path, 0, A)
    save(tmp_path, 1, A)
    save(tmp_path, 1, A, name="copy")
    save(tmp_path, 0, B, name="other", account="210987654321")
    result = history.load(tmp_path)
    assert result.latest.account_id == "123456789012"
    assert len(result.points) == 2


def test_one_scan_isnt_a_history(tmp_path):
    save(tmp_path, 0, A)
    with pytest.raises(CompareError, match="Only one scan"):
        history.load(tmp_path)


def test_an_empty_directory_says_so(tmp_path):
    with pytest.raises(CompareError, match="No Preflight exports"):
        history.load(tmp_path)
