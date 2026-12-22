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


# --- disks ----------------------------------------------------------------


def volume(volume_id="vol-1", encrypted=False, size=100, volume_tags=None, **extra):
    return {
        "VolumeId": volume_id,
        "Size": size,
        "State": "in-use",
        "Encrypted": encrypted,
        "Tags": volume_tags or [],
        **extra,
    }


def ec2(*volumes):
    return {"describe_volumes": {"Volumes": list(volumes)}}


def disk_findings(*volumes):
    return [
        f
        for f in findings(UNENCRYPTED_STORAGE, ec2(*volumes))
        if f.resource.kind == "ec2:ebs-volumes"
    ]


def test_unencrypted_volumes_are_one_finding_for_the_region():
    (finding,) = disk_findings(
        volume("vol-a", size=50, volume_tags=tags(Name="web")),
        volume("vol-b", size=500),
        volume("vol-c", encrypted=True),
    )
    assert finding.title == "2 unencrypted EBS volumes"
    assert finding.resource.id == "us-east-1"
    assert finding.resource.region == "us-east-1"
    assert finding.level is Severity.MEDIUM
    assert finding.confidence is Confidence.MEDIUM, "what's on a disk can't be seen"
    assert finding.evidence[0] == (
        "2 EBS volumes stored unencrypted, 550 GB in all: vol-b, web (vol-a)."
    ), "biggest first"


def test_a_long_list_is_cut_short():
    (finding,) = disk_findings(*(volume(f"vol-{index}", size=index) for index in range(1, 9)))
    assert finding.evidence[0].endswith("vol-8, vol-7, vol-6, vol-5, vol-4, and 3 more.")


def test_encrypted_ignored_non_production_and_dying_volumes_are_left_alone():
    assert (
        disk_findings(
            volume("vol-a", encrypted=True),
            volume("vol-b", volume_tags=tags(**{"preflight:ignore": "scratch"})),
            volume("vol-c", volume_tags=tags(Environment="sandbox")),
            volume("vol-d", State="deleting"),
        )
        == []
    )


def test_no_volumes_no_finding():
    assert disk_findings() == []
