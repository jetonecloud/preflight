"""The table of Lambda runtimes, which is copied by hand and so can be wrong."""

from __future__ import annotations

import boto3

from preflight.modules.upgrades.runtimes import RUNTIMES


def test_every_runtime_botocore_knows_is_in_the_table():
    client = boto3.session.Session(region_name="us-east-1").client("lambda")
    known = set(client.meta.service_model.shape_for("Runtime").enum)
    assert known - set(RUNTIMES) == set(), "add them from the pages in runtimes.py"


def test_updates_are_never_blocked_before_a_runtime_is_retired():
    # AWS's own page has this one the wrong way round.
    exceptions = {"nodejs4.3-edge"}
    for identifier, runtime in RUNTIMES.items():
        if identifier not in exceptions:
            assert runtime.updates_blocked >= runtime.deprecated, identifier


def test_a_successor_outlasts_what_it_replaces():
    for identifier, runtime in RUNTIMES.items():
        successor = RUNTIMES[runtime.successor]
        if runtime.successor != identifier:
            assert successor.deprecated >= runtime.deprecated, identifier


def test_nothing_is_told_to_move_somewhere_it_will_soon_have_to_leave():
    for identifier, runtime in RUNTIMES.items():
        assert RUNTIMES[runtime.successor].deprecated.year >= 2028, identifier
