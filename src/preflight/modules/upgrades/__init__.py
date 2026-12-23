"""Upgrades: what's running on a version AWS has stopped supporting.

Every version has a last day, published years ahead and easy to miss. What
happens on it depends on the service: some start charging extra, some
upgrade themselves with downtime, and some keep running unpatched until the
day a fix can't be deployed. `databases` reads RDS and Aurora,
`clusters` reads EKS, and `functions` reads Lambda against the dates in
`runtimes`.

Unlike the reliability checks, these don't leave a sandbox alone once it's
costing money: a surcharge on a staging database is as real as any other.
They do until then.

As with every module, `iam_actions` is exactly the union of what the checks
declare plus `support_actions`, and a test holds it to that.
"""

from __future__ import annotations

from preflight.modules.base import Module, ModuleStatus
from preflight.modules.upgrades.clusters import KUBERNETES_PAST_SUPPORT
from preflight.modules.upgrades.databases import DATABASES_PAST_SUPPORT
from preflight.modules.upgrades.functions import FUNCTIONS_ON_RETIRED_RUNTIMES

#: Report order: what's billing first.
CHECKS = (DATABASES_PAST_SUPPORT, KUBERNETES_PAST_SUPPORT, FUNCTIONS_ON_RETIRED_RUNTIMES)

#: Reads that belong to the scan rather than to a single check.
SUPPORT_ACTIONS = (
    # Which regions to look in. Without it we can only scan one.
    "ec2:DescribeRegions",
    # Tags for functions, whose own list doesn't return them - which is how
    # environment tags and `preflight:ignore` reach them.
    "tag:GetResources",
)

UPGRADES = Module(
    key="upgrades",
    name="Upgrades",
    summary="Databases, Kubernetes clusters and Lambda functions on versions AWS has "
    "stopped supporting, or is charging extra for.",
    status=ModuleStatus.AVAILABLE,
    checks=CHECKS,
    support_actions=SUPPORT_ACTIONS,
    iam_actions=(
        "ec2:DescribeRegions",
        # Databases, and when RDS stops supporting each major version.
        "rds:DescribeDBInstances",
        "rds:DescribeDBMajorEngineVersions",
        # The same for Kubernetes.
        "eks:ListClusters",
        "eks:DescribeCluster",
        "eks:DescribeClusterVersions",
        # Which runtime each function is on.
        "lambda:ListFunctions",
        # Who owns it, and whether they've asked us to look away.
        "tag:GetResources",
    ),
)

__all__ = ["CHECKS", "SUPPORT_ACTIONS", "UPGRADES"]
