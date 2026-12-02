"""Bus factor: how much of the account depends on one or two people.

Three checks, none priced. `changes` reads CloudTrail's event history for
who has been changing the account by hand. `admins` reads who holds
AdministratorAccess, for an account one person away from locked out, or
with more admins than anyone can keep track of. `owners` reads the tagging
API for resources with nobody's name on them.

As with every module, `iam_actions` is exactly the union of what the checks
declare plus `support_actions`, and a test holds it to that.
"""

from __future__ import annotations

from preflight.modules.base import Module, ModuleStatus
from preflight.modules.bus_factor.admins import ADMINS_ONE_OR_MANY
from preflight.modules.bus_factor.changes import CHANGES_FROM_FEW_PEOPLE
from preflight.modules.bus_factor.owners import RESOURCES_WITHOUT_OWNERS

#: Report order: who's doing the work, who could step in, and who to ask
#: about the things nobody remembers making.
CHECKS = (
    CHANGES_FROM_FEW_PEOPLE,
    ADMINS_ONE_OR_MANY,
    RESOURCES_WITHOUT_OWNERS,
)

#: Reads that belong to the scan rather than to a single check.
SUPPORT_ACTIONS = (
    # Which regions to look in. Without it we can only scan one.
    "ec2:DescribeRegions",
)

BUS_FACTOR = Module(
    key="bus-factor",
    name="Bus factor",
    summary="Whether changes come from one or two people, how many admins you have, "
    "resources with no clear owner.",
    status=ModuleStatus.AVAILABLE,
    checks=CHECKS,
    support_actions=SUPPORT_ACTIONS,
    iam_actions=(
        "ec2:DescribeRegions",
        # Who has been changing things. Read-only, though it isn't named
        # Get/List/Describe - see the exception in core/iam.py.
        "cloudtrail:LookupEvents",
        # Whether a user is a person: people have a console password.
        "iam:GetLoginProfile",
        # Who holds AdministratorAccess, directly or through a group.
        "iam:ListEntitiesForPolicy",
        "iam:GetGroup",
        # Who owns what.
        "tag:GetResources",
    ),
)

__all__ = ["BUS_FACTOR", "CHECKS", "SUPPORT_ACTIONS"]
