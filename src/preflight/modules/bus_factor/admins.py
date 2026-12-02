"""How many people can administer the account.

Two is the right number to start from. One, and the account is locked the
day that person leaves, loses their phone, or is simply asleep during an
incident - root can get back in, but root is an email inbox and an MFA
device that are usually also theirs. A dozen, and nobody can say who
changed what, which is the same problem from the other side.

Preflight counts who holds AWS's own `AdministratorAccess` policy, directly
or through a group. Admin rights granted by a policy of your own aren't
recognised - which is why these findings are medium confidence - and
neither are the people IAM Identity Center assigns to a permission set,
which IAM can't see. When an Identity Center role or any other role holds
the policy, people may be getting in that way, so the account isn't called
one admin short.
"""

from __future__ import annotations

from collections.abc import Iterator

from preflight.core.findings import Confidence, Finding, Resource, Severity
from preflight.core.scan import ScanContext
from preflight.modules.base import Check
from preflight.modules.bus_factor.common import GLOBAL, MODULE, has_password, listing, plural

#: AWS's managed policy that grants everything.
ADMIN_POLICY = "AdministratorAccess"

#: More admins than this and "who did that?" stops having an answer.
MANY_ADMINS = 5


def admins_one_or_many(ctx: ScanContext) -> Iterator[Finding]:
    """A single IAM user who can administer the account, or more than a handful."""
    from preflight.core import aws

    arn = f"arn:{ctx.identity.partition}:iam::aws:policy/{ADMIN_POLICY}"

    def entities(kind: str, key: str) -> list[dict]:
        try:
            return ctx.collect("iam:ListEntitiesForPolicy", key, PolicyArn=arn, EntityFilter=kind)
        except aws.NotFound:
            return []  # A partition without the policy: nobody holds it.

    direct = [str(user.get("UserName")) for user in entities("User", "PolicyUsers")]
    groups = [str(group.get("GroupName")) for group in entities("Group", "PolicyGroups")]
    roles = [str(role.get("RoleName")) for role in entities("Role", "PolicyRoles")]

    through: dict[str, str] = {}
    for group in groups:
        for member in ctx.collect("iam:GetGroup", "Users", GroupName=group):
            through.setdefault(str(member.get("UserName")), group)
    users = sorted(set(direct) | set(through))
    ctx.looked_at(len(users) + len(roles))

    resource = Resource(id=ADMIN_POLICY, kind="iam:policy", region=GLOBAL, arn=arn)
    if len(users) == 1 and not roles:
        user = users[0]
        group = through.get(user)
        if user in direct:
            how = f"directly and through the {group} group" if group else "directly"
        else:
            how = f"through the {group} group"
        yield _only_one(ctx, user, how, resource)
    elif len(users) > MANY_ADMINS:
        yield _too_many(users, groups, resource)


def _only_one(ctx: ScanContext, user: str, how: str, resource: Resource) -> Finding:
    evidence = [
        f"IAM user {user} is the only principal holding {ADMIN_POLICY}, {how}.",
        "No role holds it either, so nobody is getting admin rights through "
        "IAM Identity Center or by assuming a role.",
    ]
    if not has_password(ctx, user):
        evidence.append(
            f"{user} has no console password - it may well be a pipeline's key, in "
            "which case no person can administer the account but root."
        )
    evidence.append(
        "Admin rights granted by a policy of your own aren't recognised here, so check "
        "whether anyone else has an equivalent before acting on this."
    )
    return Finding(
        check="admins-one-or-many",
        module=MODULE,
        title="One user can administer the account",
        resource=resource,
        evidence=tuple(evidence),
        recommendation=(
            "Give a second person admin access - ideally both through IAM Identity "
            "Center - and make sure the root user's email and MFA device aren't held "
            f"by {user} alone."
        ),
        confidence=Confidence.MEDIUM,
        severity=Severity.MEDIUM,
    )


def _too_many(users: list[str], groups: list[str], resource: Resource) -> Finding:
    evidence = [
        f"{plural(len(users), 'IAM user')} hold {ADMIN_POLICY}: {listing(users, 5)}.",
    ]
    if groups:
        evidence.append(f"Granted through {listing(groups)} as well as directly to users.")
    evidence.append(
        "Every one of them can change or delete anything, including each other's "
        "access, and the more there are the harder it is to say who did what."
    )
    return Finding(
        check="admins-one-or-many",
        module=MODULE,
        title=f"{len(users)} users can administer the account",
        resource=resource,
        evidence=tuple(evidence),
        recommendation=(
            "Keep admin rights for the two or three people who run the account, and give "
            "everyone else a narrower permission set - PowerUserAccess covers most "
            "engineering work without IAM."
        ),
        confidence=Confidence.HIGH,
        severity=Severity.LOW,
    )


ADMINS_ONE_OR_MANY = Check(
    key="admins-one-or-many",
    title="One admin, or too many",
    looks_for=(
        f"A single IAM user holding {ADMIN_POLICY} with no role to fall back on, or "
        f"more than {MANY_ADMINS} users holding it."
    ),
    actions=("iam:ListEntitiesForPolicy", "iam:GetGroup", "iam:GetLoginProfile"),
    run=admins_one_or_many,
)
