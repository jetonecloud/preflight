"""The overview of several accounts, as it appears in the terminal."""

from __future__ import annotations

from dataclasses import replace

import pytest
from test_overview import overview, scanned
from test_report import finding, outcome

from preflight import ui
from preflight.core.overview import Unread
from preflight.modules.cost import COST


@pytest.fixture(autouse=True)
def wide(monkeypatch):
    monkeypatch.setattr(ui.console, "_width", 200)


def render(estate, **kwargs) -> str:
    with ui.console.capture() as captured:
        ui.print_overview(estate, **kwargs)
    return captured.get()


def two(**kwargs):
    return overview(
        scanned("staging", "2" * 12, outcome([finding(monthly=90.0)])),
        scanned("production", "1" * 12, outcome([finding(monthly=200.0)])),
        **kwargs,
    )


def test_it_leads_with_the_total_and_ranks_the_accounts():
    text = render(two())
    assert "2 of 2 read" in text
    assert "2 findings, about $290/month" in text
    assert text.index("production") < text.index("staging")


def test_each_thing_to_do_first_says_which_account_it_is_in():
    assert "production - old-data (vol-0aaa1111bbbb2222a) - us-east-1" in render(two())


def test_what_is_shared_names_the_accounts():
    text = render(two())
    assert "In more than one account" in text
    assert "staging and production" in text


def test_an_account_not_read_is_never_left_unsaid():
    text = render(two(unread=[Unread("sandbox", "Not allowed in.", "Check the trust policy.")]))
    assert "2 of 3 read" in text
    assert "missing from every figure here" in text
    assert "sandbox - Not allowed in." in text
    assert "Check the trust policy." in text


def test_nothing_found_says_so_without_a_dollar_figure():
    text = render(overview(scanned("a", "1" * 12, outcome())))
    assert "Nothing worth flagging" in text
    assert "$0" not in text
    assert "Start here" not in text


def test_the_files_are_listed_under_the_account_they_are_for():
    estate = two()
    scans = tuple(replace(scan, files=(f"./{scan.name}.json",)) for scan in estate.scans)
    text = render(replace(estate, scans=scans), json_path="./all.json")
    assert "production ./production.json" in text
    assert "this overview ./all.json" in text


def test_it_is_ascii_and_a_name_is_not_markup():
    text = render(overview(scanned("[red]prod", "1" * 12, outcome([finding()]))))
    assert "[red]prod" in text
    assert text.isascii()


def test_a_long_list_of_shared_checks_is_cut_short_and_says_so():
    def everything():
        checks = COST.checks[: ui.SHARED_SHOWN + 1]
        assert len(checks) == ui.SHARED_SHOWN + 1
        return [outcome([finding()], check=check) for check in checks]

    text = render(
        overview(scanned("a", "1" * 12, *everything()), scanned("b", "2" * 12, *everything()))
    )
    assert "and 1 more check." in text
