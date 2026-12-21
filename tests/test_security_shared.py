"""Snapshots and images that anyone can copy."""

from __future__ import annotations

from conftest import days_ago, denied, findings, run, tags

from preflight.core.findings import Confidence, Severity
from preflight.modules.security.shared import PUBLIC_SNAPSHOTS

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
