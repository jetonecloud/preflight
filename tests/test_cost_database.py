"""Stopped RDS instances and old manual snapshots."""

from __future__ import annotations

import pytest
from conftest import datapoints, days_ago, denied, findings, run, tags

from preflight.core.findings import Confidence, Severity
from preflight.modules.cost.database import (
    IDLE_DATABASES,
    OLD_DATABASE_SNAPSHOTS,
    OLD_MANUAL_SNAPSHOT_DAYS,
    STOPPED_DATABASES,
)


def database(identifier="analytics", status="stopped", storage=100, **extra):
    return {
        "DBInstanceIdentifier": identifier,
        "DBInstanceArn": f"arn:aws:rds:us-east-1:123456789012:db:{identifier}",
        "DBInstanceStatus": status,
        "DBInstanceClass": "db.t3.large",
        "Engine": "postgres",
        "AllocatedStorage": storage,
        "StorageType": "gp2",
        **extra,
    }


def db_snapshot(identifier="before-cutover", age=400, storage=100, kind="manual", **extra):
    return {
        "DBSnapshotIdentifier": identifier,
        "DBSnapshotArn": f"arn:aws:rds:us-east-1:123456789012:snapshot:{identifier}",
        "DBInstanceIdentifier": "app",
        "SnapshotType": kind,
        "Status": "available",
        "Engine": "postgres",
        "AllocatedStorage": storage,
        "SnapshotCreateTime": days_ago(age),
        **extra,
    }


# --- stopped databases ----------------------------------------------------


def test_flags_a_stopped_database_and_prices_its_storage():
    found = findings(STOPPED_DATABASES, {"describe_db_instances": {"DBInstances": [database()]}})
    assert len(found) == 1
    assert found[0].confidence is Confidence.HIGH
    assert round(found[0].monthly_usd, 2) == 11.5  # 100 GB gp2
    assert any("7 days" in line for line in found[0].evidence)


def test_a_small_stopped_database_is_still_worth_mentioning():
    """The automatic restart is the surprise, not the storage bill."""
    found = findings(
        STOPPED_DATABASES, {"describe_db_instances": {"DBInstances": [database(storage=20)]}}
    )
    assert found[0].level is Severity.MEDIUM


def test_a_running_database_is_not_a_finding():
    running = database(status="available")
    assert findings(STOPPED_DATABASES, {"describe_db_instances": {"DBInstances": [running]}}) == ()


def test_multi_az_storage_is_called_out():
    found = findings(
        STOPPED_DATABASES, {"describe_db_instances": {"DBInstances": [database(MultiAZ=True)]}}
    )
    assert any("twice" in line for line in found[0].evidence)
    assert round(found[0].monthly_usd, 2) == 23.0  # 100 GB gp2, charged twice for Multi-AZ
    assert "Multi-AZ" in found[0].estimate.basis


def test_the_ignore_tag_works_on_rds_tag_lists():
    kept = database(TagList=tags(**{"preflight:ignore": "on purpose"}))
    assert findings(STOPPED_DATABASES, {"describe_db_instances": {"DBInstances": [kept]}}) == ()


def test_missing_rds_permission_skips_the_check():
    outcome = run(STOPPED_DATABASES, {"describe_db_instances": denied("DescribeDBInstances")})
    assert outcome.status == "skipped"
    assert outcome.missing_action == "rds:DescribeDBInstances"


# --- old manual snapshots -------------------------------------------------


def test_flags_an_old_manual_snapshot():
    found = findings(
        OLD_DATABASE_SNAPSHOTS, {"describe_db_snapshots": {"DBSnapshots": [db_snapshot()]}}
    )
    assert len(found) == 1
    assert found[0].confidence is Confidence.MEDIUM
    assert round(found[0].monthly_usd, 2) == 3.14  # a third of 100 GB at $0.095
    assert "1.1 years" in found[0].title


def test_a_recent_manual_snapshot_is_left_alone():
    young = db_snapshot(age=OLD_MANUAL_SNAPSHOT_DAYS - 1)
    assert (
        findings(OLD_DATABASE_SNAPSHOTS, {"describe_db_snapshots": {"DBSnapshots": [young]}}) == ()
    )


def test_automated_snapshots_are_never_flagged():
    """Those are the retention policy doing its job."""
    automated = db_snapshot(kind="automated")
    found = findings(
        OLD_DATABASE_SNAPSHOTS, {"describe_db_snapshots": {"DBSnapshots": [automated]}}
    )
    assert found == ()


def test_only_manual_snapshots_are_requested():
    calls: list[dict] = []

    def record(**params):
        calls.append(params)
        return {"DBSnapshots": []}

    findings(OLD_DATABASE_SNAPSHOTS, {"describe_db_snapshots": record})
    assert calls and calls[0].get("SnapshotType") == "manual"


def test_snapshots_still_being_taken_are_skipped():
    creating = db_snapshot(Status="creating")
    assert (
        findings(OLD_DATABASE_SNAPSHOTS, {"describe_db_snapshots": {"DBSnapshots": [creating]}})
        == ()
    )


# --- databases nobody connects to -----------------------------------------


def watched(*databases, connections=0.0, hours=336):
    return {
        "describe_db_instances": {"DBInstances": list(databases)},
        "get_metric_statistics": datapoints([connections] * hours, "Maximum"),
    }


def running(**extra):
    return database(status="available", **extra)


def test_flags_a_database_nobody_connects_to_and_prices_all_of_it():
    (found,) = findings(IDLE_DATABASES, watched(running()))
    assert found.id == "cost/idle-databases/us-east-1/analytics"
    assert found.confidence is Confidence.MEDIUM
    # db.t3.large running PostgreSQL, and 100 GB of gp2.
    assert found.monthly_usd == pytest.approx(0.145 * 730 + 11.5)
    assert found.level is Severity.HIGH
    assert "db.t3.large at $0.145/hour x 730 hours (built-in price table" in found.estimate.basis
    assert "plus 100 GB of RDS gp2 storage at $0.1150/GB-month" in found.estimate.basis


def test_a_standby_doubles_the_instance_and_the_storage():
    (found,) = findings(IDLE_DATABASES, watched(running(MultiAZ=True)))
    assert found.monthly_usd == pytest.approx(2 * (0.145 * 730 + 11.5))
    assert "Multi-AZ" in found.estimate.basis
    assert "with a standby" in found.evidence[1]


def test_the_live_price_is_used_and_named():
    import json

    price = {"unit": "Hrs", "pricePerUnit": {"USD": "0.2000"}}
    offer = json.dumps({"terms": {"OnDemand": {"a": {"priceDimensions": {"b": price}}}}})
    responses = {**watched(running()), "get_products": {"PriceList": [offer]}}
    (found,) = findings(IDLE_DATABASES, responses)
    assert found.monthly_usd == pytest.approx(0.2 * 730 + 11.5)
    assert "live pricing API, us-east-1" in found.estimate.basis


def test_a_database_with_no_known_price_says_what_the_figure_leaves_out():
    (found,) = findings(IDLE_DATABASES, watched(running(Engine="sqlserver-se")))
    assert found.monthly_usd == pytest.approx(11.5)
    assert any("for its storage alone" in line for line in found.evidence)


def test_one_connection_is_enough_to_be_left_alone():
    responses = watched(running())
    responses["get_metric_statistics"] = datapoints([0.0] * 335 + [1.0], "Maximum")
    assert findings(IDLE_DATABASES, responses) == ()


def test_no_data_is_not_no_connections():
    assert findings(IDLE_DATABASES, watched(running(), hours=0)) == ()
    assert findings(IDLE_DATABASES, watched(running(), hours=100)) == (), "off for most of it"


@pytest.mark.parametrize(
    "extra",
    [
        {"status": "stopped"},
        {"DBClusterIdentifier": "orders"},
        {"ReadReplicaSourceDBInstanceIdentifier": "app"},
        {"ReadReplicaDBInstanceIdentifiers": ["analytics-replica"]},
        {"InstanceCreateTime": days_ago(5)},
        {"TagList": tags(**{"preflight:ignore": "quarterly close"})},
    ],
    ids=["stopped", "in-a-cluster", "a-replica", "replicated", "new", "ignored"],
)
def test_databases_whose_silence_means_nothing_are_left_alone(extra):
    assert findings(IDLE_DATABASES, watched(database(**{"status": "available", **extra}))) == ()


def test_a_long_window_is_read_by_the_day():
    asked = []

    def metric(**params):
        asked.append(params)
        return datapoints([0.0] * 60, "Maximum")

    responses = {**watched(running()), "get_metric_statistics": metric}
    (found,) = findings(IDLE_DATABASES, responses, lookback_days=60)
    assert asked[0]["Period"] == 86400
    assert asked[0]["Dimensions"] == [{"Name": "DBInstanceIdentifier", "Value": "analytics"}]
    assert "last 60 days" in found.evidence[0]


def test_idle_databases_without_cloudwatch_is_skipped():
    responses = {**watched(running()), "get_metric_statistics": denied("GetMetricStatistics")}
    outcome = run(IDLE_DATABASES, responses)
    assert outcome.status == "skipped"
    assert outcome.missing_action == "cloudwatch:GetMetricStatistics"
