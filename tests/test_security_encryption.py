"""Data stored without encryption."""

from __future__ import annotations

from conftest import denied, findings, run, tags

from preflight.core.findings import Confidence, Severity
from preflight.modules.security.encryption import UNENCRYPTED_STORAGE


def database(identifier="orders", encrypted=False, database_tags=None, **extra):
    return {
        "DBInstanceIdentifier": identifier,
        "DBInstanceArn": f"arn:aws:rds:us-east-1:123456789012:db:{identifier}",
        "DBInstanceStatus": "available",
        "Engine": "postgres",
        "AllocatedStorage": 200,
        "StorageEncrypted": encrypted,
        "TagList": database_tags if database_tags is not None else tags(Name=identifier),
        **extra,
    }


def rds(*databases):
    return {"describe_db_instances": {"DBInstances": list(databases)}}


def database_findings(*databases):
    return [
        f
        for f in findings(UNENCRYPTED_STORAGE, rds(*databases))
        if f.resource.kind.startswith("rds:")
    ]


def test_flags_a_database_stored_unencrypted():
    (finding,) = database_findings(database(database_tags=tags(Environment="production")))
    assert finding.title == "Unencrypted postgres database"
    assert finding.resource.id == "orders"
    assert finding.resource.kind == "rds:db"
    assert finding.level is Severity.MEDIUM
    assert finding.confidence is Confidence.HIGH, "a tag says production"
    assert finding.estimate is None, "encrypting costs nothing, and saves nothing"
    assert "postgres, 200 GB allocated." in finding.evidence
    assert "can't encrypt a database in place" in finding.recommendation


def test_untagged_is_reported_with_medium_confidence():
    (finding,) = database_findings(database(database_tags=[]))
    assert finding.confidence is Confidence.MEDIUM
    assert any("tag it" in line for line in finding.evidence)


def test_encrypted_databases_are_counted_and_left_alone():
    outcome = run(UNENCRYPTED_STORAGE, rds(database(encrypted=True), database("b", encrypted=True)))
    assert outcome.findings == ()
    assert outcome.examined == 2


def test_non_production_ignored_and_dying_databases_are_left_alone():
    assert (
        database_findings(
            database("dev-db", database_tags=tags(Environment="dev")),
            database("kept", database_tags=tags(**{"preflight:ignore": "legacy"})),
            database("going", DBInstanceStatus="deleting"),
        )
        == []
    )


def test_a_replica_is_fixed_with_its_source():
    found = database_findings(
        database("primary"),
        database("replica", ReadReplicaSourceDBInstanceIdentifier="primary"),
    )
    assert [finding.resource.id for finding in found] == ["primary"]


def test_an_aurora_cluster_is_one_finding_not_one_per_instance():
    found = database_findings(
        database("api-1", Engine="aurora-postgresql", DBClusterIdentifier="api"),
        database("api-2", Engine="aurora-postgresql", DBClusterIdentifier="api"),
    )
    (finding,) = found
    assert finding.title == "Unencrypted aurora-postgresql cluster"
    assert finding.resource.id == "api"
    assert finding.resource.kind == "rds:cluster"
    assert finding.resource.arn == "arn:aws:rds:us-east-1:123456789012:cluster:api"
    assert "aurora-postgresql, 2 instances: api-1, api-2." in finding.evidence


def test_without_permission_the_check_is_skipped():
    outcome = run(UNENCRYPTED_STORAGE, {"describe_db_instances": denied("DescribeDBInstances")})
    assert outcome.status == "skipped"
    assert outcome.missing_action == "rds:DescribeDBInstances"
