"""EKS clusters on a Kubernetes version AWS has stopped supporting, or soon will.

Kubernetes moves faster than anything else in an account: a version gets 14
months of standard support, then 12 more at six times the hourly price, and
then AWS upgrades the control plane whether the workloads are ready or not.
A cluster nobody has touched for a year and a bit is paying for it.
"""

from __future__ import annotations

from collections.abc import Iterator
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
from preflight.core.pricing import eks_extended_monthly
from preflight.core.scan import ScanContext, ignored, parse_timestamp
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

CHECK = "kubernetes-past-support"

#: The upgrade policy of a cluster that opted out of extended support. The
#: default is EXTENDED.
OPTED_OUT = "STANDARD"

#: States with nothing to upgrade.
GONE = frozenset({"CREATING", "DELETING", "FAILED"})

#: One minor version at a time is an EKS rule, and the reason a cluster left
#: for two years is a project rather than an afternoon.
_RECOMMENDATION = (
    "Upgrade the control plane one minor version at a time, then the nodes and add-ons to "
    "match, until it's on a version in standard support{target}. EKS upgrade insights lists "
    "anything still calling an API the next version removes: clear that first."
)


@dataclass(frozen=True)
class Lifecycle:
    """When one Kubernetes version stops being supported, and then stops altogether."""

    version: str
    standard_ends: datetime
    extended_ends: datetime | None


def kubernetes_past_support(ctx: ScanContext) -> Iterator[Finding]:
    """EKS clusters whose version is out of standard support, or nearly."""
    for region in ctx.regions:
        # A list of names, unlike every other list call here.
        names = [str(name) for name in ctx.collect("eks:ListClusters", "clusters", region=region)]
        if not names:
            continue
        lifecycles = _lifecycles(ctx, region)
        for name in names:
            ctx.looked_at()
            answer = ctx.call("eks:DescribeCluster", region=region, name=name)
            finding = _judge(ctx, region, answer.get("cluster") or {}, lifecycles)
            if finding is not None:
                yield finding


def _lifecycles(ctx: ScanContext, region: str) -> dict[str, Lifecycle]:
    found: dict[str, Lifecycle] = {}
    for version in ctx.collect(
        "eks:DescribeClusterVersions", "clusterVersions", region=region, includeAll=True
    ):
        standard_ends = parse_timestamp(version.get("endOfStandardSupportDate"))
        if standard_ends is None:
            continue
        name = str(version.get("clusterVersion"))
        found[name] = Lifecycle(
            version=name,
            standard_ends=standard_ends,
            extended_ends=parse_timestamp(version.get("endOfExtendedSupportDate")),
        )
    return found


def _judge(
    ctx: ScanContext, region: str, cluster: dict[str, Any], lifecycles: dict[str, Lifecycle]
) -> Finding | None:
    lifecycle = lifecycles.get(str(cluster.get("version")))
    if lifecycle is None or cluster.get("status") in GONE:
        return None
    # EKS returns tags as a plain mapping, not a list of pairs.
    tags = {str(key): str(value) for key, value in (cluster.get("tags") or {}).items()}
    if ignored(tags):
        return None
    left = days_until(lifecycle.standard_ends, ctx.now)
    if left > SOON_DAYS or (left > 0 and non_production(tags)):
        return None

    opted_out = (cluster.get("upgradePolicy") or {}).get("supportType") == OPTED_OUT
    version = f"Kubernetes {lifecycle.version}"
    estimate: Estimate | None = None
    confidence = Confidence.HIGH
    final = lifecycle.extended_ends
    final_left = days_until(final, ctx.now) if final else None

    if left > 0:
        title = f"{version} leaves standard support {in_days(left)}"
        evidence = [
            f"Runs {version}. Standard support for it ends on {day(lifecycle.standard_ends)}, "
            f"{in_days(left)}."
        ]
        if opted_out:
            evidence.append(
                "Its upgrade policy is STANDARD, so EKS will then upgrade the control plane "
                "by itself, and the nodes will be left on the old version."
            )
        else:
            monthly, _ = eks_extended_monthly()
            evidence.append(
                "Its upgrade policy is EXTENDED, the default, so it will then be charged for "
                f"extended support: about ${monthly:,.0f} a month more."
            )
        caveat = environment_caveat(tags)
        if caveat:
            evidence.append(caveat)
        severity = Severity.MEDIUM if opted_out or left <= URGENT_DAYS else Severity.LOW
        confidence = confidence_for(tags)
    elif opted_out or (final_left is not None and final_left <= 0):
        title = f"{version} is due a forced upgrade"
        evidence = [
            f"Runs {version}. "
            + (
                f"Standard support for it ended on {day(lifecycle.standard_ends)}, and its "
                "upgrade policy is STANDARD."
                if opted_out or final is None
                else f"Extended support for it ended on {day(final)}."
            ),
            "EKS upgrades the control plane by itself, at a time it doesn't announce, and "
            "leaves the nodes on the old version. An API the next version removed stops "
            "working then.",
        ]
        severity = Severity.HIGH
    else:
        monthly, basis = eks_extended_monthly()
        estimate = Estimate(monthly, basis)
        title = f"Paying for extended support of {version}"
        evidence = [
            f"Runs {version}. Standard support for it ended on {day(lifecycle.standard_ends)}, "
            "and the cluster has cost $0.60 an hour instead of $0.10 since."
        ]
        if final is not None and final_left is not None:
            evidence.append(
                f"Extended support ends on {day(final)}, {in_days(final_left)}. After that, "
                "EKS upgrades the control plane by itself, ready or not."
            )
        severity = at_least(Severity.MEDIUM, monthly)

    name = str(cluster.get("name"))
    return Finding(
        check=CHECK,
        module=MODULE,
        title=title,
        resource=Resource(
            id=name,
            kind="eks:cluster",
            region=region,
            name=tags.get("Name"),
            arn=str(cluster.get("arn") or "") or ctx.arn("eks", region, f"cluster/{name}"),
            tags=tags,
        ),
        evidence=tuple(evidence),
        recommendation=_RECOMMENDATION.format(target=_target(lifecycles)),
        severity=severity,
        confidence=confidence,
        estimate=estimate,
    )


def _target(lifecycles: dict[str, Lifecycle]) -> str:
    newest = max(lifecycles.values(), key=lambda lifecycle: lifecycle.standard_ends)
    return f" ({newest.version}, the newest, is until {day(newest.standard_ends)})"


KUBERNETES_PAST_SUPPORT = Check(
    key=CHECK,
    title="Kubernetes past standard support",
    looks_for="EKS versions that cost six times as much to keep running, or soon will.",
    actions=("eks:ListClusters", "eks:DescribeCluster", "eks:DescribeClusterVersions"),
    run=kubernetes_past_support,
)
