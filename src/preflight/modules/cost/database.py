"""Databases that cost money while doing nothing.

RDS has a specific trap worth knowing about: stopping an instance doesn't
stop the bill, and it doesn't stay stopped. AWS restarts a stopped RDS
instance after seven days, so "we stopped it to save money" quietly becomes
"we're paying full price again" a week later, and nobody gets an email
about it.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from preflight.core.findings import (
    Confidence,
    Estimate,
    Finding,
    Resource,
    Severity,
    at_least,
)
from preflight.core.metrics import HOUR, MetricRequest, window_periods
from preflight.core.pricing import (
    HOURS_PER_MONTH,
    RDS_SNAPSHOT_GB_MONTH,
    SNAPSHOT_FILL_RATIO,
    rds_storage_monthly,
)
from preflight.core.scan import ScanContext, ignored, name_of, tags_to_dict
from preflight.modules.base import Check

MODULE = "cost"

#: Manual snapshots are kept deliberately, so we leave them alone for a good
#: while. Six months is long enough that "we might need to roll back" has
#: stopped being true.
OLD_MANUAL_SNAPSHOT_DAYS = 180

#: How much of the window has to have datapoints before no connections means
#: nobody connected. A database that was stopped for most of it isn't idle.
MIN_METRIC_COVERAGE = 0.5


def stopped_databases(ctx: ScanContext) -> Iterator[Finding]:
    """Stopped RDS instances, which are still billed for storage and restart themselves."""
    for region in ctx.regions:
        for database in ctx.collect("rds:DescribeDBInstances", "DBInstances", region=region):
            ctx.looked_at()
            if database.get("DBInstanceStatus") != "stopped":
                continue

            tags = tags_to_dict(database.get("TagList"))
            if ignored(tags):
                continue

            identifier = str(database.get("DBInstanceIdentifier") or "")
            size = float(database.get("AllocatedStorage") or 0)
            storage_type = str(database.get("StorageType") or "gp2")
            if size <= 0:
                continue

            monthly, basis = rds_storage_monthly(storage_type, size)
            multi_az = bool(database.get("MultiAZ"))
            if multi_az:
                monthly *= 2
                basis += " Doubled for Multi-AZ, which charges the storage twice over."
            engine = str(database.get("Engine") or "database")

            evidence = [
                "The instance is stopped, but RDS keeps billing for its allocated "
                "storage and any backups.",
                f"{size:,.0f} GB of {storage_type} storage for a "
                f"{database.get('DBInstanceClass')} {engine} instance.",
                "AWS restarts a stopped RDS instance automatically after 7 days, "
                "so the compute charge comes back on its own.",
            ]
            if multi_az:
                evidence.append("Multi-AZ, so the storage is charged twice over.")

            yield Finding(
                check="stopped-databases",
                module=MODULE,
                title=f"Stopped {engine} instance still billing for storage",
                resource=Resource(
                    id=identifier,
                    kind="rds:instance",
                    region=region,
                    name=name_of(tags),
                    arn=str(database.get("DBInstanceArn") or ""),
                    tags=tags,
                ),
                evidence=tuple(evidence),
                recommendation=(
                    "Decide one way or the other: take a final snapshot and delete "
                    "it, or start it and use it. A stopped RDS instance is the "
                    "worst of both - you pay for it and it isn't available."
                ),
                confidence=Confidence.HIGH,
                estimate=Estimate(monthly, basis),
                # Worth reading about even on a small instance: the automatic
                # restart is the part that surprises people, not the storage.
                severity=at_least(Severity.MEDIUM, monthly),
            )


def idle_databases(ctx: ScanContext) -> Iterator[Finding]:
    """Running databases that nobody connected to, not once, all window.

    The bar is none at all rather than few. A connection is how a database is
    used, so a single one may be the monthly report it's kept for, and RDS
    doesn't count its own.
    """
    for region in ctx.regions:
        databases = [
            database
            for database in ctx.collect("rds:DescribeDBInstances", "DBInstances", region=region)
            if _could_be_idle(ctx, database)
        ]
        ctx.looked_at(len(databases))
        if not databases:
            continue

        period = window_periods(ctx.lookback_days)
        series = ctx.metrics(
            region,
            [
                MetricRequest(
                    key=str(database["DBInstanceIdentifier"]),
                    namespace="AWS/RDS",
                    metric="DatabaseConnections",
                    dimensions={"DBInstanceIdentifier": str(database["DBInstanceIdentifier"])},
                    statistics=("Maximum",),
                    period=period,
                )
                for database in databases
            ],
        )
        expected = ctx.lookback_days * (24 if period == HOUR else 1)

        for database in databases:
            connections = series.get(str(database["DBInstanceIdentifier"]))
            if connections is None or connections.count < expected * MIN_METRIC_COVERAGE:
                continue
            if connections.maximum() != 0:
                continue
            yield _idle_finding(ctx, region, database)


def _could_be_idle(ctx: ScanContext, database: dict[str, Any]) -> bool:
    """Whether having no connections would mean anything.

    A replica, and the source of one, can be doing its job with nobody
    connected to it. So can an instance in a cluster, which may be the one
    that takes over.
    """
    if database.get("DBInstanceStatus") != "available":
        return False
    if (
        database.get("DBClusterIdentifier")
        or database.get("ReadReplicaSourceDBInstanceIdentifier")
        or database.get("ReadReplicaDBInstanceIdentifiers")
        or database.get("ReadReplicaDBClusterIdentifiers")
    ):
        return False
    if ignored(tags_to_dict(database.get("TagList"))):
        return False
    age = ctx.days_since(database.get("InstanceCreateTime"))
    return age is None or age >= ctx.lookback_days


def _idle_finding(ctx: ScanContext, region: str, database: dict[str, Any]) -> Finding:
    identifier = str(database["DBInstanceIdentifier"])
    tags = tags_to_dict(database.get("TagList"))
    engine = str(database.get("Engine") or "database")
    instance_class = str(database.get("DBInstanceClass") or "")
    multi_az = bool(database.get("MultiAZ"))
    evidence = [
        f"Nobody connected to it in the last {ctx.lookback_days} days: the most connections "
        "open at once was 0.",
        f"It's running, as a {instance_class} {engine} instance"
        + (" with a standby." if multi_az else "."),
    ]
    monthly, basis = _running_cost(ctx, region, database)
    if monthly is None:
        evidence.append(
            f"Preflight has no price for {instance_class} running {engine}, so the figure is "
            "for its storage alone. The instance costs more than that."
        )
        monthly, basis = _storage_cost(database)
    return Finding(
        check="idle-databases",
        module=MODULE,
        title=f"Running {engine} database nobody connects to",
        resource=Resource(
            id=identifier,
            kind="rds:instance",
            region=region,
            name=name_of(tags),
            arn=str(database.get("DBInstanceArn") or ""),
            tags=tags,
        ),
        evidence=tuple(evidence),
        recommendation=(
            "Ask whoever made it, and check for anything that runs monthly or less. Then "
            "take a final snapshot and delete it: the snapshot can be restored if somebody "
            "turns out to need it. Stopping it isn't a fix, since AWS starts it again after "
            "7 days."
        ),
        # Something that connects once a quarter looks the same from here.
        confidence=Confidence.MEDIUM,
        estimate=Estimate(monthly, basis),
    )


def _running_cost(
    ctx: ScanContext, region: str, database: dict[str, Any]
) -> tuple[float | None, str]:
    """The instance and its storage together, or `None` if it can't be priced."""
    instance_class = str(database.get("DBInstanceClass") or "")
    multi_az = bool(database.get("MultiAZ"))
    priced = ctx.prices.database_hourly(
        region, instance_class, str(database.get("Engine") or ""), multi_az=multi_az
    )
    if priced is None:
        return None, ""
    rate, live = priced
    storage, storage_basis = _storage_cost(database)
    source = f"live pricing API, {region}" if live else "built-in price table, us-east-1"
    return rate * HOURS_PER_MONTH + storage, (
        f"{instance_class}{' Multi-AZ' if multi_az else ''} at ${rate:.3f}/hour x "
        f"{HOURS_PER_MONTH} hours ({source}, on-demand), plus {storage_basis}"
    )


def _storage_cost(database: dict[str, Any]) -> tuple[float, str]:
    """What its disks cost a month, twice over with a standby."""
    monthly, basis = rds_storage_monthly(
        str(database.get("StorageType") or "gp2"), float(database.get("AllocatedStorage") or 0)
    )
    if database.get("MultiAZ"):
        return monthly * 2, f"{basis} The storage is doubled for Multi-AZ."
    return monthly, basis


def old_database_snapshots(ctx: ScanContext) -> Iterator[Finding]:
    """Manual RDS snapshots old enough that nobody is going to restore them.

    Automated snapshots are left alone entirely: they're governed by the
    instance's retention window, so flagging them would be telling someone
    their backup policy is working.
    """
    for region in ctx.regions:
        for snapshot in ctx.collect(
            "rds:DescribeDBSnapshots",
            "DBSnapshots",
            region=region,
            SnapshotType="manual",
        ):
            ctx.looked_at()
            # The request already asks for manual snapshots only. Checked
            # again here because the consequence of the filter not applying
            # is telling someone their automated backups are waste.
            if snapshot.get("SnapshotType") != "manual":
                continue
            if snapshot.get("Status") != "available":
                continue

            tags = tags_to_dict(snapshot.get("TagList"))
            if ignored(tags):
                continue

            age = ctx.days_since(snapshot.get("SnapshotCreateTime"))
            if age is None or age < OLD_MANUAL_SNAPSHOT_DAYS:
                continue

            identifier = str(snapshot.get("DBSnapshotIdentifier") or "")
            size = float(snapshot.get("AllocatedStorage") or 0)
            if size <= 0:
                continue

            billed = size * SNAPSHOT_FILL_RATIO
            monthly = RDS_SNAPSHOT_GB_MONTH.monthly(billed)
            basis = (
                f"{size:,.0f} GB snapshot, charged incrementally: we assume "
                f"{SNAPSHOT_FILL_RATIO:.0%} of it ({billed:,.0f} GB) at "
                f"${RDS_SNAPSHOT_GB_MONTH.amount:.3f}/GB-month "
                f"({RDS_SNAPSHOT_GB_MONTH.note})."
            )

            kept_for = f"{age / 365:.1f} years" if age >= 365 else f"{age:,.0f} days"
            source = str(snapshot.get("DBInstanceIdentifier") or "an instance")
            evidence = [
                f"Taken manually {age:,.0f} days ago, from {source}.",
                "Manual snapshots are never cleaned up automatically - they "
                "outlive the instance they came from and keep billing.",
                f"Engine {snapshot.get('Engine')}, {size:,.0f} GB allocated.",
            ]

            yield Finding(
                check="old-database-snapshots",
                module=MODULE,
                title=f"Manual database snapshot kept for {kept_for}",
                resource=Resource(
                    id=identifier,
                    kind="rds:snapshot",
                    region=region,
                    name=name_of(tags),
                    arn=str(snapshot.get("DBSnapshotArn") or ""),
                    tags=tags,
                ),
                evidence=tuple(evidence),
                recommendation=(
                    "Check whether anyone would ever restore it. If it's kept for "
                    "a compliance reason, tag it 'preflight:ignore' so it stops "
                    "showing up here; otherwise delete it."
                ),
                confidence=Confidence.MEDIUM,
                estimate=Estimate(monthly, basis),
            )


STOPPED_DATABASES = Check(
    key="stopped-databases",
    title="Stopped RDS instances",
    looks_for="Databases that are stopped but still charged for storage - and restart themselves.",
    actions=("rds:DescribeDBInstances",),
    run=stopped_databases,
)

IDLE_DATABASES = Check(
    key="idle-databases",
    title="Databases nobody connects to",
    looks_for="Running databases that haven't had a single connection in the whole window.",
    actions=("rds:DescribeDBInstances", "cloudwatch:GetMetricStatistics", "pricing:GetProducts"),
    run=idle_databases,
)

OLD_DATABASE_SNAPSHOTS = Check(
    key="old-database-snapshots",
    title="Old manual database snapshots",
    looks_for="Manual RDS snapshots old enough that nobody is going to restore them.",
    actions=("rds:DescribeDBSnapshots",),
    run=old_database_snapshots,
)
