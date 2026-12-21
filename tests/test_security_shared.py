"""Snapshots and images that anyone can copy."""

from __future__ import annotations

import pytest
from botocore.exceptions import ClientError
from conftest import days_ago, denied, findings, run, tags

from preflight.core.findings import Confidence, Severity
from preflight.modules.security.shared import PUBLIC_DATABASE_SNAPSHOTS, PUBLIC_SNAPSHOTS

IGNORE = {"preflight:ignore": "on purpose"}


def snapshot(snapshot_id="snap-0123456789abcdef0", public=True, snapshot_tags=None):
    return {
        "SnapshotId": snapshot_id,
        "VolumeSize": 200,
        "State": "completed",
        "StartTime": days_ago(45),
        "Tags": snapshot_tags or [],
        "public": public,
    }


def image(public=True, image_tags=None):
    return {
        "ImageId": "ami-0123456789abcdef0",
        "Name": "api-golden",
        "CreationDate": "2026-05-16T12:00:00.000Z",
        "Public": public,
        "Tags": image_tags or [],
    }


def disks(*snapshots, images=()):
    """EC2, honouring the filter that asks for what everybody can restore."""

    def describe(**params):
        assert params["OwnerIds"] == ["self"], "other people's public snapshots aren't ours"
        everyone = params.get("RestorableByUserIds") == ["all"]
        return {"Snapshots": [s for s in snapshots if s["public"] or not everyone]}

    return {"describe_snapshots": describe, "describe_images": {"Images": list(images)}}


def test_flags_a_snapshot_shared_with_everyone():
    found = findings(PUBLIC_SNAPSHOTS, disks(snapshot(snapshot_tags=tags(Name="crm"))))
    assert len(found) == 1
    finding = found[0]
    assert finding.title == "Disk snapshot anyone can copy"
    assert finding.resource.id == "snap-0123456789abcdef0"
    assert finding.resource.kind == "ec2:snapshot"
    assert finding.resource.name == "crm"
    assert finding.level is Severity.HIGH
    assert finding.confidence is Confidence.HIGH
    assert "Taken 45 days ago, from a 200 GB volume." in finding.evidence


def test_private_snapshots_are_counted_and_left_alone():
    private = snapshot("snap-0123456789abcdef1", public=False)
    outcome = run(PUBLIC_SNAPSHOTS, disks(snapshot(), private))
    assert [f.resource.id for f in outcome.findings] == ["snap-0123456789abcdef0"]
    assert outcome.examined == 2


def test_flags_an_image_anyone_can_launch():
    found = findings(PUBLIC_SNAPSHOTS, disks(images=[image()]))
    assert len(found) == 1
    assert found[0].title == "Machine image anyone can launch"
    assert found[0].resource.kind == "ec2:image"
    assert found[0].resource.name == "api-golden"
    assert "Built 30 days ago." in found[0].evidence


def test_a_private_image_is_fine():
    outcome = run(PUBLIC_SNAPSHOTS, disks(images=[image(public=False)]))
    assert outcome.findings == ()
    assert outcome.examined == 1


def test_disks_shared_on_purpose_can_be_tagged():
    ours = disks(
        snapshot(snapshot_tags=tags(**IGNORE)),
        images=[image(image_tags=tags(**IGNORE))],
    )
    assert findings(PUBLIC_SNAPSHOTS, ours) == ()


def test_missing_snapshot_permission_skips_and_names_it():
    outcome = run(PUBLIC_SNAPSHOTS, {"describe_snapshots": denied("DescribeSnapshots")})
    assert outcome.status == "skipped"
    assert outcome.missing_action == "ec2:DescribeSnapshots"


# --- database snapshots ---------------------------------------------------


def database(shared_with=("all",), *, cluster=False, encrypted=False, **more):
    """One snapshot, of an instance or an Aurora cluster, and who can restore it."""
    prefix = "DBCluster" if cluster else "DB"
    method = "db_cluster" if cluster else "db"
    snapshot = {
        f"{prefix}SnapshotIdentifier": "before-migration",
        f"{prefix}SnapshotArn": "arn:aws:rds:us-east-1:123456789012:snapshot:before-migration",
        "SnapshotType": "manual",
        "Status": "available",
        "Engine": "aurora-mysql" if cluster else "postgres",
        "StorageEncrypted" if cluster else "Encrypted": encrypted,
        "SnapshotCreateTime": days_ago(52),
        "TagList": [],
        **more,
    }

    def attributes(**params):
        assert params == {f"{prefix}SnapshotIdentifier": "before-migration"}
        restore = {"AttributeName": "restore", "AttributeValues": list(shared_with)}
        return {
            f"{prefix}SnapshotAttributesResult": {
                f"{prefix}SnapshotIdentifier": "before-migration",
                f"{prefix}SnapshotAttributes": [restore],
            }
        }

    return {
        f"describe_{method}_snapshots": {f"{prefix}Snapshots": [snapshot]},
        f"describe_{method}_snapshot_attributes": attributes,
    }


@pytest.mark.parametrize(
    ("cluster", "kind"), [(False, "rds:snapshot"), (True, "rds:cluster-snapshot")]
)
def test_flags_a_database_snapshot_anyone_can_restore(cluster, kind):
    found = findings(PUBLIC_DATABASE_SNAPSHOTS, database(cluster=cluster))
    assert len(found) == 1
    finding = found[0]
    assert finding.title == "Database snapshot anyone can restore"
    assert finding.resource.id == "before-migration"
    assert finding.resource.kind == kind
    assert finding.level is Severity.HIGH
    assert finding.confidence is Confidence.HIGH
    assert "taken 52 days ago" in finding.evidence[1]


def test_sharing_with_named_accounts_is_the_right_way():
    outcome = run(PUBLIC_DATABASE_SNAPSHOTS, database(shared_with=["210987654321"]))
    assert outcome.findings == ()
    assert outcome.examined == 1


@pytest.mark.parametrize("cluster", [False, True])
def test_an_encrypted_snapshot_is_not_asked_about(cluster):
    """It can't be public, so there's nothing to spend a call on."""
    responses = database(cluster=cluster, encrypted=True)
    method = "db_cluster" if cluster else "db"
    responses[f"describe_{method}_snapshot_attributes"] = AssertionError("asked anyway")
    outcome = run(PUBLIC_DATABASE_SNAPSHOTS, responses)
    assert outcome.status == "ran"
    assert outcome.findings == ()


def test_a_snapshot_deleted_mid_scan_is_not_a_failure():
    responses = database()
    responses["describe_db_snapshot_attributes"] = ClientError(
        {"Error": {"Code": "DBSnapshotNotFound", "Message": "gone"}}, "DescribeDBSnapshotAttributes"
    )
    assert findings(PUBLIC_DATABASE_SNAPSHOTS, responses) == ()


def test_a_database_snapshot_shared_on_purpose_can_be_tagged():
    assert findings(PUBLIC_DATABASE_SNAPSHOTS, database(TagList=tags(**IGNORE))) == ()


def test_a_role_from_before_this_check_skips_it_and_names_the_permission():
    responses = database()
    responses["describe_db_snapshot_attributes"] = denied("DescribeDBSnapshotAttributes")
    outcome = run(PUBLIC_DATABASE_SNAPSHOTS, responses)
    assert outcome.status == "skipped"
    assert outcome.missing_action == "rds:DescribeDBSnapshotAttributes"
