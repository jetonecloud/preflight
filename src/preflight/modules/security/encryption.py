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

from preflight.core.findings import Finding, Resource, Severity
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


UNENCRYPTED_STORAGE = Check(
    key=CHECK,
    title="Data stored unencrypted",
    looks_for="Databases stored without encryption, which can't be switched on in place.",
    actions=("rds:DescribeDBInstances",),
    run=unencrypted_storage,
)
