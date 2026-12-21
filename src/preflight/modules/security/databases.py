"""Databases the internet can connect to.

RDS gives a database a public address when "Public access" is on, and from
then on its security groups are the only thing between it and everyone else.
One setting or the other is common and survivable. Both open together is a
login prompt on the internet, guarded by one password.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from preflight.core.findings import Confidence, Finding, Resource, Severity
from preflight.core.scan import ScanContext, ignored, tags_to_dict
from preflight.modules.base import Check
from preflight.modules.environment import non_production
from preflight.modules.security.network import admits_anyone

MODULE = "security"

#: States with nothing to connect to, now or later.
GONE = frozenset({"creating", "deleting", "failed"})


def public_databases(ctx: ScanContext) -> Iterator[Finding]:
    """Databases with a public address, and whether their groups let anyone in."""
    for region in ctx.regions:
        databases = ctx.collect("rds:DescribeDBInstances", "DBInstances", region=region)
        if not databases:
            continue
        groups: dict[str, Any] | None = None

        for database in databases:
            ctx.looked_at()
            if not database.get("PubliclyAccessible"):
                continue
            if database.get("DBInstanceStatus") in GONE:
                continue
            tags = tags_to_dict(database.get("TagList"))
            port = _port(database)
            if ignored(tags) or port is None:
                continue
            if groups is None:
                groups = _rules_by_group(ctx, region)

            attached = [
                str(group.get("VpcSecurityGroupId"))
                for group in database.get("VpcSecurityGroups") or ()
            ]
            wide_open = [
                group
                for group in attached
                if group in groups and admits_anyone(groups[group], port)
            ]
            if wide_open:
                yield _open_finding(ctx, region, database, tags, port, wide_open)
            elif not attached or any(group not in groups for group in attached):
                # A group shared from another account: we can't say it's open,
                # and mustn't say it's closed.
                continue
            elif not non_production(tags):
                yield _address_finding(ctx, region, database, tags)


def _port(database: dict[str, Any]) -> int | None:
    port = (database.get("Endpoint") or {}).get("Port") or database.get("DbInstancePort")
    return int(port) if port else None


def _rules_by_group(ctx: ScanContext, region: str) -> dict[str, Any]:
    return {
        str(group.get("GroupId")): group.get("IpPermissions") or ()
        for group in ctx.collect("ec2:DescribeSecurityGroups", "SecurityGroups", region=region)
    }


def _resource(
    ctx: ScanContext, region: str, database: dict[str, Any], tags: dict[str, str]
) -> Resource:
    identifier = str(database.get("DBInstanceIdentifier"))
    return Resource(
        id=identifier,
        kind="rds:db",
        region=region,
        arn=database.get("DBInstanceArn") or ctx.arn("rds", region, f"db:{identifier}"),
        tags=tags,
    )


def _open_finding(
    ctx: ScanContext,
    region: str,
    database: dict[str, Any],
    tags: dict[str, str],
    port: int,
    groups: list[str],
) -> Finding:
    engine = str(database.get("Engine") or "database")
    evidence = [
        f"Public access is on, and {', '.join(groups)} lets the whole internet "
        f"reach port {port}. A password is all that's left.",
    ]
    if database.get("DBInstanceStatus") == "stopped":
        evidence.append("It's stopped now, but RDS starts a stopped database again after 7 days.")
    if non_production(tags):
        evidence.append(
            "It's tagged as not production, which matters less here: copies of "
            "production data end up in databases like this one."
        )
    evidence.append(
        "Whether its subnets route to the internet isn't checked. If they don't, "
        "nobody outside can connect."
    )
    return Finding(
        check="public-databases",
        module=MODULE,
        title=f"{engine} database open to the internet",
        resource=_resource(ctx, region, database, tags),
        evidence=tuple(evidence),
        recommendation=(
            "Narrow the security group to the addresses that need it, then turn "
            "Public access off. People can still connect through a VPN or a "
            "Session Manager port forward. Something outside AWS may be using the "
            "public address, so check its connections first."
        ),
        confidence=Confidence.HIGH,
        severity=Severity.HIGH,
    )


def _address_finding(
    ctx: ScanContext, region: str, database: dict[str, Any], tags: dict[str, str]
) -> Finding:
    engine = str(database.get("Engine") or "database")
    return Finding(
        check="public-databases",
        module=MODULE,
        title=f"{engine} database with a public address",
        resource=_resource(ctx, region, database, tags),
        evidence=(
            "Public access is on. Its security groups don't let the whole "
            "internet in today, so one rule added in a hurry would.",
        ),
        recommendation=(
            "If everything that connects is inside the VPC, turn Public access "
            "off. If something outside needs it, tag it 'preflight:ignore'."
        ),
        confidence=Confidence.MEDIUM,
        severity=Severity.LOW,
    )


PUBLIC_DATABASES = Check(
    key="public-databases",
    title="Databases reachable from the internet",
    looks_for="Databases with a public address, and whether anyone can connect to them.",
    actions=("rds:DescribeDBInstances", "ec2:DescribeSecurityGroups"),
    run=public_databases,
)
