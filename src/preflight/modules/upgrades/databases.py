"""Databases on a major version AWS has stopped supporting, or soon will.

When a MySQL or PostgreSQL major version leaves standard support, RDS does
one of two things, and which one is a setting few people know they chose.
By default the database is enrolled in Extended Support: nothing changes
except the bill, which grows by the vCPU, every hour, and doubles in the
third year. With Extended Support switched off, RDS schedules the major
upgrade itself, downtime included.

The dates come from RDS rather than from a table here, so they're right for
the region and stay right when AWS moves one.
"""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from preflight.core.findings import (
    Confidence,
    Estimate,
    Finding,
    Resource,
    Severity,
    at_least,
)
from preflight.core.pricing import database_vcpus, rds_extended_monthly
from preflight.core.scan import (
    ScanContext,
    ignored,
    name_of,
    parse_timestamp,
    tags_to_dict,
)
from preflight.modules.base import Check
from preflight.modules.environment import confidence_for, non_production
from preflight.modules.upgrades.common import (
    MODULE,
    SOON_DAYS,
    URGENT_DAYS,
    day,
    days_until,
    environment_caveat,
    in_days,
)

CHECK = "databases-past-support"

#: The engines Extended Support exists for. The commercial ones and MariaDB
#: have lifecycles of their own, which RDS doesn't describe this way.
ENGINES = {
    "mysql": "MySQL",
    "postgres": "PostgreSQL",
    "aurora-mysql": "Aurora MySQL",
    "aurora-postgresql": "Aurora PostgreSQL",
}

STANDARD = "open-source-rds-standard-support"
EXTENDED = "open-source-rds-extended-support"

#: `EngineLifecycleSupport` when someone opted out of Extended Support. Any
#: other answer, or none, is the default: enrolled.
OPTED_OUT = "open-source-rds-extended-support-disabled"

#: States with nothing to upgrade.
GONE = frozenset({"creating", "deleting", "deleted", "failed"})


@dataclass(frozen=True)
class Lifecycle:
    """When one major version stops being supported, and then stops altogether."""

    major: str
    standard_ends: datetime
    extended_starts: datetime | None
    extended_ends: datetime | None


@dataclass(frozen=True)
class Database:
    """An instance on its own, or a cluster and everything in it."""

    id: str
    engine: str
    version: str
    members: tuple[dict[str, Any], ...]
    is_cluster: bool
    tags: dict[str, str]

    @property
    def product(self) -> str:
        return ENGINES[self.engine]

    @property
    def opted_out(self) -> bool:
        return any(member.get("EngineLifecycleSupport") == OPTED_OUT for member in self.members)

    def vcpus(self) -> int | None:
        """Every vCPU the surcharge applies to, standbys included.

        `None` when any of them can't be counted, since part of a figure
        reads like all of it.
        """
        total = 0
        for member in self.members:
            count = database_vcpus(str(member.get("DBInstanceClass") or ""))
            if count is None:
                return None
            total += count * (2 if member.get("MultiAZ") and not self.is_cluster else 1)
        return total


def databases_past_support(ctx: ScanContext) -> Iterator[Finding]:
    """RDS and Aurora databases whose major version is out of standard support, or nearly."""
    for region in ctx.regions:
        databases = _databases(ctx, region)
        if not databases:
            continue
        lifecycles = _lifecycles(ctx, region)
        for database in databases:
            versions = lifecycles.get(database.engine, ())
            lifecycle = _lifecycle_of(database.version, versions)
            if lifecycle is None:
                continue
            finding = _judge(ctx, region, database, lifecycle, _newest(versions))
            if finding is not None:
                yield finding


# --- reading --------------------------------------------------------------


def _databases(ctx: ScanContext, region: str) -> list[Database]:
    """One entry per thing you'd upgrade: a cluster is upgraded as a whole."""
    clusters: dict[str, list[dict[str, Any]]] = {}
    alone: list[dict[str, Any]] = []
    for instance in ctx.collect("rds:DescribeDBInstances", "DBInstances", region=region):
        ctx.looked_at()
        if instance.get("Engine") not in ENGINES or instance.get("DBInstanceStatus") in GONE:
            continue
        if ignored(tags_to_dict(instance.get("TagList"))):
            continue
        cluster = instance.get("DBClusterIdentifier")
        if cluster:
            clusters.setdefault(str(cluster), []).append(instance)
        else:
            alone.append(instance)
    return [
        *(_database(str(one.get("DBInstanceIdentifier")), [one], False) for one in alone),
        *(_database(cluster, members, True) for cluster, members in clusters.items()),
    ]


def _database(identifier: str, members: Sequence[dict[str, Any]], is_cluster: bool) -> Database:
    first = members[0]
    return Database(
        id=identifier,
        engine=str(first.get("Engine")),
        version=str(first.get("EngineVersion") or ""),
        members=tuple(members),
        is_cluster=is_cluster,
        tags=tags_to_dict(first.get("TagList")),
    )


def _lifecycles(ctx: ScanContext, region: str) -> dict[str, tuple[Lifecycle, ...]]:
    """What RDS says about every major version it knows, by engine."""
    found: dict[str, list[Lifecycle]] = {}
    for version in ctx.collect(
        "rds:DescribeDBMajorEngineVersions", "DBMajorEngineVersions", region=region
    ):
        periods = {
            str(period.get("LifecycleSupportName")): period
            for period in version.get("SupportedEngineLifecycles") or ()
        }
        extended = periods.get(EXTENDED, {})
        standard_ends = parse_timestamp(periods.get(STANDARD, {}).get("LifecycleSupportEndDate"))
        if standard_ends is None:
            # A version too new to have a date isn't about to run out.
            continue
        found.setdefault(str(version.get("Engine")), []).append(
            Lifecycle(
                major=str(version.get("MajorEngineVersion")),
                standard_ends=standard_ends,
                extended_starts=parse_timestamp(extended.get("LifecycleSupportStartDate")),
                extended_ends=parse_timestamp(extended.get("LifecycleSupportEndDate")),
            )
        )
    return {engine: tuple(versions) for engine, versions in found.items()}


def _lifecycle_of(version: str, lifecycles: Sequence[Lifecycle]) -> Lifecycle | None:
    """The major version `13.9`, `8.0.35` or `8.0.mysql_aurora.3.04.0` belongs to.

    Matched against the versions RDS listed instead of being split on dots:
    PostgreSQL's major is one number and MySQL's is two.
    """
    for lifecycle in lifecycles:
        if version == lifecycle.major or version.startswith(f"{lifecycle.major}."):
            return lifecycle
    return None


def _newest(lifecycles: Sequence[Lifecycle]) -> Lifecycle | None:
    """The version that buys the most time."""
    return max(lifecycles, key=lambda lifecycle: lifecycle.standard_ends, default=None)


# --- judging --------------------------------------------------------------


def _judge(
    ctx: ScanContext,
    region: str,
    database: Database,
    lifecycle: Lifecycle,
    newest: Lifecycle | None,
) -> Finding | None:
    left = days_until(lifecycle.standard_ends, ctx.now)
    if left > SOON_DAYS:
        return None
    if left > 0:
        # Nothing is wrong yet, so a sandbox can wait until it costs something.
        if non_production(database.tags):
            return None
        return _ending(ctx, region, database, lifecycle, newest, left)
    return _ended(ctx, region, database, lifecycle, newest)


def _ending(
    ctx: ScanContext,
    region: str,
    database: Database,
    lifecycle: Lifecycle,
    newest: Lifecycle | None,
    left: float,
) -> Finding:
    name = f"{database.product} {lifecycle.major}"
    evidence = [
        f"Runs {database.product} {database.version}. Standard support for {name} ends on "
        f"{day(lifecycle.standard_ends)}, {in_days(left)}."
    ]
    if database.opted_out:
        evidence.append(
            "Extended Support is switched off for it, so RDS will then schedule the major "
            "version upgrade itself, with downtime, and it can start immediately."
        )
    else:
        evidence.append(_what_it_will_cost(database, lifecycle))
    caveat = environment_caveat(database.tags)
    if caveat:
        evidence.append(caveat)
    urgent = database.opted_out or left <= URGENT_DAYS
    return _finding(
        ctx,
        region,
        database,
        newest,
        title=f"{name} leaves standard support {in_days(left)}",
        evidence=evidence,
        severity=Severity.MEDIUM if urgent else Severity.LOW,
        confidence=confidence_for(database.tags),
    )


def _what_it_will_cost(database: Database, lifecycle: Lifecycle) -> str:
    lead = "It's enrolled in Extended Support, which starts by itself the day after"
    vcpus = database.vcpus()
    if vcpus is None:
        return f"{lead} and is charged on top of the database."
    monthly, _ = rds_extended_monthly(database.engine, lifecycle.major, vcpus)
    return f"{lead} and would add about ${monthly:,.0f} a month for its {vcpus} vCPUs."


def _ended(
    ctx: ScanContext,
    region: str,
    database: Database,
    lifecycle: Lifecycle,
    newest: Lifecycle | None,
) -> Finding:
    name = f"{database.product} {lifecycle.major}"
    evidence = [
        f"Runs {database.product} {database.version}. Standard support for {name} ended on "
        f"{day(lifecycle.standard_ends)}."
    ]
    final = lifecycle.extended_ends
    final_left = days_until(final, ctx.now) if final else None

    if database.opted_out or (final_left is not None and final_left <= 0):
        evidence.append(
            "Extended Support is switched off for it, so RDS upgrades it to a newer major "
            "version by itself. That means downtime, and it can start at any time."
            if database.opted_out
            else f"Extended Support for it ended on {day(final)} too, so RDS upgrades it to a "  # type: ignore[arg-type]
            "newer major version by itself. That means downtime, and it can start at any time."
        )
        return _finding(
            ctx,
            region,
            database,
            newest,
            title=f"{name} is due a forced upgrade",
            evidence=evidence,
            severity=Severity.HIGH,
        )

    estimate = _surcharge(ctx, database, lifecycle, evidence)
    if final is not None and final_left is not None:
        evidence.append(
            f"Extended Support ends on {day(final)}. After that, RDS upgrades it by itself, "
            "with downtime."
        )
    forced_soon = final_left is not None and final_left <= SOON_DAYS
    return _finding(
        ctx,
        region,
        database,
        newest,
        title=(
            f"Paying for extended support of {name}"
            if estimate
            else f"{name} is past standard support"
        ),
        evidence=evidence,
        estimate=estimate,
        severity=(
            Severity.HIGH
            if forced_soon
            else at_least(Severity.MEDIUM, estimate.monthly_usd if estimate else None)
        ),
    )


def _surcharge(
    ctx: ScanContext, database: Database, lifecycle: Lifecycle, evidence: list[str]
) -> Estimate | None:
    """What it's costing, or a line of evidence on why there's no figure."""
    if any(member.get("DBInstanceStatus") == "stopped" for member in database.members):
        evidence.append(
            "It's stopped, so there's no figure here. RDS starts a stopped database again "
            "after 7 days, and running it is charged for Extended Support."
        )
        return None
    vcpus = database.vcpus()
    if vcpus is None:
        evidence.append(
            "It's charged for Extended Support on top of its usual price. There's no figure "
            "here because its instance class doesn't say how many vCPUs that covers."
        )
        return None
    started = lifecycle.extended_starts or lifecycle.standard_ends
    monthly, basis = rds_extended_monthly(
        database.engine, lifecycle.major, vcpus, days_in=-days_until(started, ctx.now)
    )
    line = "Since then it's been charged for Extended Support, by the vCPU, on top of its price."
    if any(member.get("MultiAZ") for member in database.members) and not database.is_cluster:
        line += " The Multi-AZ standby is charged for too."
    elif len(database.members) > 1:
        line += f" All {len(database.members)} instances in the cluster count."
    evidence.append(line)
    return Estimate(monthly, basis)


def _finding(
    ctx: ScanContext,
    region: str,
    database: Database,
    newest: Lifecycle | None,
    *,
    title: str,
    evidence: Sequence[str],
    severity: Severity,
    confidence: Confidence = Confidence.HIGH,
    estimate: Estimate | None = None,
) -> Finding:
    kind = "cluster" if database.is_cluster else "db"
    arn = "" if database.is_cluster else str(database.members[0].get("DBInstanceArn") or "")
    target = "a supported major version"
    if newest is not None and days_until(newest.standard_ends, ctx.now) > SOON_DAYS:
        target = (
            f"a newer major version ({database.product} {newest.major} is supported until "
            f"{day(newest.standard_ends)})"
        )
    return Finding(
        check=CHECK,
        module=MODULE,
        title=title,
        resource=Resource(
            id=database.id,
            kind=f"rds:{kind}",
            region=region,
            name=name_of(database.tags),
            arn=arn or ctx.arn("rds", region, f"{kind}:{database.id}"),
            tags=database.tags,
        ),
        evidence=tuple(evidence),
        recommendation=(
            f"Upgrade to {target}. Restore a snapshot and rehearse it there first, with the "
            "application pointed at the copy; an RDS blue/green deployment keeps the real "
            "switch to a minute or so. Check extensions, drivers and replicas before the day."
        ),
        severity=severity,
        confidence=confidence,
        estimate=estimate,
    )


DATABASES_PAST_SUPPORT = Check(
    key=CHECK,
    title="Databases past standard support",
    looks_for="MySQL and PostgreSQL versions AWS charges extra to keep running, or soon will.",
    actions=("rds:DescribeDBInstances", "rds:DescribeDBMajorEngineVersions"),
    run=databases_past_support,
)
