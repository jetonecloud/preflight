"""Data stored without encryption.

Encryption at rest is cheap to have and dear to add afterwards: AWS can't
encrypt a database or a disk in place, so turning it on later means copying
everything and moving over to the copy. It's also what every security
questionnaire asks first, and what stops a copy getting out - an encrypted
snapshot can't be made public, and sharing one means sharing its key.

Nothing here is priced. Encrypting with the AWS managed keys costs nothing,
and there's no saving to estimate on the way.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from preflight.core.findings import Confidence, Finding, Resource, Severity
from preflight.core.scan import ScanContext, ignored, name_of, tags_to_dict
from preflight.modules.base import Check
from preflight.modules.environment import confidence_for, non_production

MODULE = "security"
CHECK = "unencrypted-storage"

#: States with no data to protect, now or soon.
GONE = frozenset({"creating", "deleting", "deleted", "failed"})


def unencrypted_storage(ctx: ScanContext) -> Iterator[Finding]:
    """Databases and disks stored unencrypted, and regions that won't encrypt new disks."""
    for region in ctx.regions:
        yield from _databases(ctx, region)
        yield from _disks(ctx, region)


# --- databases ------------------------------------------------------------


def _databases(ctx: ScanContext, region: str) -> Iterator[Finding]:
    clusters: dict[str, list[dict[str, Any]]] = {}
    for database in ctx.collect("rds:DescribeDBInstances", "DBInstances", region=region):
        ctx.looked_at()
        if database.get("StorageEncrypted") or database.get("DBInstanceStatus") in GONE:
            continue
        # A replica is encrypted when its source is: fixing the source fixes it.
        if database.get("ReadReplicaSourceDBInstanceIdentifier"):
            continue
        tags = tags_to_dict(database.get("TagList"))
        if ignored(tags) or non_production(tags):
            continue
        cluster = database.get("DBClusterIdentifier")
        if cluster:
            # Aurora encrypts the cluster's storage, not an instance's, so a
            # cluster of three is one problem, not three.
            clusters.setdefault(str(cluster), []).append(database)
            continue
        yield _database_finding(ctx, region, database, tags)

    for cluster, members in clusters.items():
        yield _cluster_finding(ctx, region, cluster, members)


#: Why it matters, said once for databases of either kind.
_DATABASE_RECOMMENDATION = (
    "RDS can't encrypt a database in place. Take a snapshot, copy it with "
    "encryption on, restore the copy, and move the application over - plan "
    "for the time that takes, or use replication to keep it short. Until then, "
    "snapshots of it can be shared with anyone."
)


def _database_finding(
    ctx: ScanContext, region: str, database: dict[str, Any], tags: dict[str, str]
) -> Finding:
    identifier = str(database.get("DBInstanceIdentifier"))
    engine = str(database.get("Engine") or "database")
    size = database.get("AllocatedStorage")
    evidence = [
        "Storage encryption is off, so its disks, backups and snapshots are all "
        "stored unencrypted.",
        f"{engine}" + (f", {int(size):,} GB allocated." if size else "."),
    ]
    if not tags:
        evidence.append("Nothing tags it as production or not; tag it to say which.")
    return Finding(
        check=CHECK,
        module=MODULE,
        title=f"Unencrypted {engine} database",
        resource=Resource(
            id=identifier,
            kind="rds:db",
            region=region,
            name=name_of(tags),
            arn=str(database.get("DBInstanceArn") or "")
            or ctx.arn("rds", region, f"db:{identifier}"),
            tags=tags,
        ),
        evidence=tuple(evidence),
        recommendation=_DATABASE_RECOMMENDATION,
        confidence=confidence_for(tags),
        severity=Severity.MEDIUM,
    )


def _cluster_finding(
    ctx: ScanContext, region: str, cluster: str, members: list[dict[str, Any]]
) -> Finding:
    first = members[0]
    tags = tags_to_dict(first.get("TagList"))
    engine = str(first.get("Engine") or "aurora")
    names = ", ".join(sorted(str(member.get("DBInstanceIdentifier")) for member in members))
    count = len(members)
    evidence = (
        "The cluster's storage isn't encrypted, so neither are its backups or snapshots.",
        f"{engine}, {count} instance{'' if count == 1 else 's'}: {names}.",
    )
    return Finding(
        check=CHECK,
        module=MODULE,
        title=f"Unencrypted {engine} cluster",
        resource=Resource(
            id=cluster,
            kind="rds:cluster",
            region=region,
            name=name_of(tags),
            arn=ctx.arn("rds", region, f"cluster:{cluster}"),
            tags=tags,
        ),
        evidence=evidence,
        recommendation=_DATABASE_RECOMMENDATION,
        confidence=confidence_for(tags),
        severity=Severity.MEDIUM,
    )


# --- disks ----------------------------------------------------------------

#: How many volumes a finding names before it says "and N more".
NAMED = 5

#: Volume states with nothing on them worth protecting.
VOLUME_GONE = frozenset({"deleting", "deleted", "error"})


def _disks(ctx: ScanContext, region: str) -> Iterator[Finding]:
    """One finding per region: the fix is the same for every volume in it."""
    volumes = ctx.collect("ec2:DescribeVolumes", "Volumes", region=region)
    if not volumes:
        # No disks, nothing to protect: a region nobody uses isn't a finding
        # for having the default off.
        return
    unencrypted: list[dict[str, Any]] = []
    for volume in volumes:
        ctx.looked_at()
        if volume.get("Encrypted") or volume.get("State") in VOLUME_GONE:
            continue
        tags = tags_to_dict(volume.get("Tags"))
        if ignored(tags) or non_production(tags):
            continue
        unencrypted.append(volume)

    by_default = _encrypted_by_default(ctx, region)
    if unencrypted:
        yield _disk_finding(region, unencrypted, by_default=by_default)
    elif not by_default:
        yield _default_finding(region, len(volumes))


def _encrypted_by_default(ctx: ScanContext, region: str) -> bool:
    """Whether the region encrypts every new volume, asked or not."""
    answer = ctx.call("ec2:GetEbsEncryptionByDefault", region=region)
    return bool(answer.get("EbsEncryptionByDefault"))


def _volume_label(volume: dict[str, Any]) -> str:
    volume_id = str(volume.get("VolumeId"))
    name = name_of(tags_to_dict(volume.get("Tags")))
    return f"{name} ({volume_id})" if name else volume_id


#: One CLI line turns it on, per region, and changes no existing volume.
_TURN_ON = "aws ec2 enable-ebs-encryption-by-default --region {region}"

#: What to do about a volume that's already unencrypted.
_REPLACE = (
    "An existing volume can't be encrypted in place: snapshot it, copy the "
    "snapshot with encryption on, and swap in a volume made from the copy at "
    "the next maintenance window."
)


def _resource(region: str) -> Resource:
    return Resource(id=region, kind="ec2:ebs-volumes", region=region, name="EBS volumes")


def _disk_finding(region: str, volumes: list[dict[str, Any]], *, by_default: bool) -> Finding:
    count = len(volumes)
    size = sum(int(volume.get("Size") or 0) for volume in volumes)
    # Biggest first: they're the ones with the most on them.
    ranked = sorted(volumes, key=lambda volume: -int(volume.get("Size") or 0))
    named = ", ".join(_volume_label(volume) for volume in ranked[:NAMED])
    more = f", and {count - NAMED} more" if count > NAMED else ""
    plural = "volume" if count == 1 else "volumes"
    evidence = [
        f"{count} EBS {plural} stored unencrypted, {size:,} GB in all: {named}{more}.",
        "A snapshot of an unencrypted volume is unencrypted too, and can be made public.",
    ]
    if by_default:
        evidence.append(
            "Encryption by default is on in this region, so these are from before "
            "it was. New volumes are encrypted."
        )
        recommendation = _REPLACE
    else:
        evidence.append(
            "Encryption by default is off in this region, so new volumes will be "
            "unencrypted too unless whoever makes them asks."
        )
        recommendation = (
            f"Turn on encryption by default for the region ({_TURN_ON.format(region=region)}), "
            f"so every new volume is encrypted. {_REPLACE}"
        )
    return Finding(
        check=CHECK,
        module=MODULE,
        title=f"{count} unencrypted EBS {plural}",
        resource=_resource(region),
        evidence=tuple(evidence),
        recommendation=recommendation,
        # What's on a disk is invisible from here: it could be a cache.
        confidence=Confidence.MEDIUM,
        # The default being on means the problem has stopped growing.
        severity=Severity.LOW if by_default else Severity.MEDIUM,
    )


def _default_finding(region: str, count: int) -> Finding:
    plural = "volume" if count == 1 else "volumes"
    return Finding(
        check=CHECK,
        module=MODULE,
        title="New EBS volumes won't be encrypted",
        resource=_resource(region),
        evidence=(
            f"Encryption by default is off in this region. Its {count} {plural} "
            "are encrypted, because whoever made them asked.",
            "The next one made by a script, a console click or a tool that doesn't "
            "ask will be unencrypted.",
        ),
        recommendation=(
            f"Turn it on: {_TURN_ON.format(region=region)}. It costs nothing, "
            "changes no existing volume, and new volumes use the AWS managed key "
            "unless you pick another."
        ),
        confidence=Confidence.HIGH,
        severity=Severity.LOW,
    )


UNENCRYPTED_STORAGE = Check(
    key=CHECK,
    title="Data stored unencrypted",
    looks_for="Databases and disks stored without encryption, which can't be switched on in place.",
    actions=("rds:DescribeDBInstances", "ec2:DescribeVolumes", "ec2:GetEbsEncryptionByDefault"),
    run=unencrypted_storage,
)
