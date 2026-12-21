"""Copies of your data that anyone with an AWS account can take.

A public bucket gets noticed eventually; a public snapshot rarely does. It
doesn't answer on a URL, and it holds the whole disk: the application, its
configuration, and whatever was written to it. Somebody
needed to get one to a contractor, "public" was the setting that worked, and
nobody set it back.

Encrypted copies can't be made public, so everything reported here is
readable by whoever takes it.
"""

from __future__ import annotations

from collections.abc import Iterator

from preflight.core.findings import Confidence, Finding, Resource, Severity
from preflight.core.scan import ScanContext, ignored, name_of, tags_to_dict
from preflight.modules.base import Check

MODULE = "security"


# --- disks ----------------------------------------------------------------


def public_snapshots(ctx: ScanContext) -> Iterator[Finding]:
    """EBS snapshots and machine images shared with every AWS account."""
    for region in ctx.regions:
        yield from _public_disks(ctx, region)
        yield from _public_images(ctx, region)


def _public_disks(ctx: ScanContext, region: str) -> Iterator[Finding]:
    snapshots = ctx.collect("ec2:DescribeSnapshots", "Snapshots", region=region, OwnerIds=["self"])
    if not snapshots:
        return
    ctx.looked_at(len(snapshots))

    # A snapshot doesn't say who it's shared with. Asking for the ones
    # everybody can restore is one more call, rather than one per snapshot.
    for snapshot in ctx.collect(
        "ec2:DescribeSnapshots",
        "Snapshots",
        region=region,
        OwnerIds=["self"],
        RestorableByUserIds=["all"],
    ):
        tags = tags_to_dict(snapshot.get("Tags"))
        if ignored(tags):
            continue
        snapshot_id = str(snapshot.get("SnapshotId"))
        size = float(snapshot.get("VolumeSize") or 0)
        age = ctx.days_since(snapshot.get("StartTime"))

        evidence = [
            "It's shared with every AWS account: anyone can make a volume from "
            "it and read the whole disk.",
        ]
        if size and age is not None:
            evidence.append(f"Taken {age:,.0f} days ago, from a {size:,.0f} GB volume.")

        yield Finding(
            check="public-snapshots",
            module=MODULE,
            title="Disk snapshot anyone can copy",
            resource=Resource(
                id=snapshot_id,
                kind="ec2:snapshot",
                region=region,
                name=name_of(tags),
                arn=ctx.arn("ec2", region, f"snapshot/{snapshot_id}"),
                tags=tags,
            ),
            evidence=tuple(evidence),
            recommendation=(
                "Make it private, and share it with the one account that needs it "
                "if there is one. Then change any password or key that was on the "
                "disk: making it private doesn't recall copies. Block public "
                "access for EBS snapshots stops it happening again."
            ),
            confidence=Confidence.HIGH,
            severity=Severity.HIGH,
        )


def _public_images(ctx: ScanContext, region: str) -> Iterator[Finding]:
    for image in ctx.collect("ec2:DescribeImages", "Images", region=region, Owners=["self"]):
        ctx.looked_at()
        if not image.get("Public"):
            continue
        tags = tags_to_dict(image.get("Tags"))
        if ignored(tags):
            continue
        image_id = str(image.get("ImageId"))
        age = ctx.days_since(image.get("CreationDate"))

        evidence = [
            "Its launch permission is public: anyone can start an instance from "
            "it and read what's on the disk.",
        ]
        if age is not None:
            evidence.append(f"Built {age:,.0f} days ago.")
        evidence.append(
            "An image built from a running server carries its configuration "
            "along: environment files, SSH keys, shell history."
        )

        yield Finding(
            check="public-snapshots",
            module=MODULE,
            title="Machine image anyone can launch",
            resource=Resource(
                id=image_id,
                kind="ec2:image",
                region=region,
                name=name_of(tags) or str(image.get("Name") or "") or None,
                arn=ctx.arn("ec2", region, f"image/{image_id}"),
                tags=tags,
            ),
            evidence=tuple(evidence),
            recommendation=(
                "Make it private, and share it with named accounts if others launch "
                "it. Then change any secret that was on the disk. If publishing it "
                "is the point, tag it 'preflight:ignore'."
            ),
            confidence=Confidence.HIGH,
            severity=Severity.HIGH,
        )


PUBLIC_SNAPSHOTS = Check(
    key="public-snapshots",
    title="Public snapshots and images",
    looks_for="Disk snapshots and machine images that any AWS account can copy.",
    actions=("ec2:DescribeSnapshots", "ec2:DescribeImages"),
    run=public_snapshots,
)
