"""A scan written to JSON and read back should be the same scan."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import date, timedelta

import pytest
from conftest import NOW

from preflight import demo
from preflight.core import paper
from preflight.core.accept import Acceptance
from preflight.core.export import ExportError, load, restore
from preflight.core.report import SCHEMA_VERSION


@pytest.fixture(scope="module")
def scanned():
    # The sample times itself by the real clock; pin that for the comparisons.
    finished = NOW + timedelta(seconds=12.34)
    return replace(demo.build(now=NOW), started_at=NOW, finished_at=finished)


@pytest.fixture
def data(scanned):
    return json.loads(scanned.to_json())


def reopened(result):
    return restore(json.loads(result.to_json()))


def test_nothing_is_lost_on_the_way_there_and_back(scanned):
    assert reopened(scanned).to_json() == scanned.to_json()


def test_the_time_it_took_survives_timestamps_to_the_second(scanned):
    """Any start within a second, any length: the file only has whole seconds."""
    small = replace(scanned, outcomes=(), accepted=(), _findings=())
    for start in range(0, 1000, 97):
        for length in range(0, 2500, 29):
            began = NOW + timedelta(milliseconds=start)
            timed = replace(
                small, started_at=began, finished_at=began + timedelta(milliseconds=length)
            )
            assert reopened(timed).to_dict()["scan"] == timed.to_dict()["scan"], (start, length)


def test_times_that_disagree_with_the_duration_are_kept(data):
    data["scan"]["duration_seconds"] = 90000
    result = restore(data)
    assert result.finished_at.isoformat() == data["scan"]["finished_at"]


@pytest.mark.parametrize("monthly", [16.425, 15.675, 0.005, 40.0, 1234.567])
def test_a_yearly_figure_is_not_rebuilt_from_rounded_cents(data, monthly):
    item = data["findings"][0]
    item["estimated_monthly_savings_usd"] = round(monthly, 2)
    item["estimated_annual_savings_usd"] = round(monthly * 12, 2)
    again = restore(data).findings[0].to_dict()
    assert again["estimated_monthly_savings_usd"] == round(monthly, 2)
    assert again["estimated_annual_savings_usd"] == round(monthly * 12, 2)


def test_a_yearly_figure_that_disagrees_is_not_believed(data):
    data["findings"][0].update(
        estimated_monthly_savings_usd=10.0, estimated_annual_savings_usd=9000.0
    )
    assert restore(data).findings[0].monthly_usd == 10.0


def test_the_pdf_comes_out_the_same(scanned):
    assert paper.build(reopened(scanned)) == paper.build(scanned)


def test_it_can_be_redacted_afterwards_with_the_same_result(scanned):
    assert reopened(scanned).redact().to_json() == scanned.redact().to_json()


def test_a_redacted_export_opens(scanned):
    hidden = scanned.redact()
    again = reopened(hidden)
    assert again.redacted
    assert again.to_json() == hidden.to_json()


def test_every_kind_of_acceptance_survives(scanned):
    ran_out, unused = scanned.findings[0], "cost/unattached-ebs-volumes/us-east-1/vol-0gone"
    result = scanned.accepting(
        [
            Acceptance(scanned.findings[1].id, "Kept.", date(2030, 1, 1), "maya"),
            Acceptance(ran_out.id, "For a while.", date(2020, 1, 1)),
            Acceptance(unused, "Long gone."),
        ],
        source="./preflight.toml",
    )
    again = reopened(result)
    assert again.to_json() == result.to_json()
    assert [item.finding.id for item in again.lapsed] == [ran_out.id]
    assert [entry.finding for entry in again.unused_acceptances] == [unused]


def test_an_export_from_before_accepting_and_names_opens(data):
    del data["accepted"], data["acceptances"], data["account"]["name"]
    for check in data["checks"]:
        del check["accepted"]
    result = restore(data)
    assert result.findings and not result.accepted
    assert result.account.name is None


def test_a_check_read_back_cannot_be_run(data):
    with pytest.raises(RuntimeError, match="no code to run"):
        restore(data).outcomes[0].check.run(None)


# --- what it refuses ----------------------------------------------------------


def test_a_finding_from_an_unlisted_check_is_refused(data):
    dropped = data["findings"][0]["check"]
    data["checks"] = [check for check in data["checks"] if check["key"] != dropped]
    with pytest.raises(ExportError, match="a check it doesn't list"):
        restore(data)


@pytest.mark.parametrize("part", ["scan", "account", "checks", "findings", "modules"])
def test_a_missing_part_is_named(data, part):
    del data[part]
    with pytest.raises(ExportError, match=f"missing part.*{part}") as raised:
        restore(data, "report.json")
    assert "cut off" in (raised.value.hint or "")


def test_a_part_of_the_wrong_shape_is_refused(data):
    data["account"] = "123456789012"
    with pytest.raises(ExportError, match="missing part"):
        restore(data)


def test_an_overview_is_told_apart_from_a_report():
    with pytest.raises(ExportError, match="overview of several accounts"):
        restore({"schema_version": 1, "accounts": []})


def test_a_newer_schema_is_refused(data):
    data["schema_version"] = SCHEMA_VERSION + 1
    with pytest.raises(ExportError, match="newer Preflight") as raised:
        restore(data)
    assert raised.value.hint == "Upgrade Preflight to open it."


def test_a_pdf_is_not_an_export(tmp_path):
    path = tmp_path / "report.pdf"
    path.write_bytes(b"%PDF-1.4\n\xff\xfe")
    with pytest.raises(ExportError, match="isn't a text file"):
        load(path)
