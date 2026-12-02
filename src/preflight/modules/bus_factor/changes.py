"""Whether the changes to the account come from one or two people.

CloudTrail's event history keeps every management event - every create,
update and delete - for ninety days, in every account, whether or not a
trail was ever set up. Read the writes and count who made them, and you
find out who the account would miss. If one name is behind nine changes in
ten, the knowledge of how anything works is in that person's head, and
their holiday is a change freeze.

The hard part is telling a person from a pipeline. Preflight goes by what
the record says about the session:

- the root user is a person, and one who shouldn't be doing day-to-day work;
- a session issued by IAM Identity Center (an `AWSReservedSSO_` role) is a
  person, named by the session - which is their Identity Center username;
- any session that came from the console is a person;
- an IAM user is a person if they have a console password, and automation
  if they only have keys;
- any other role is automation: CI, a Lambda, a deploy tool.

Changes AWS makes on your behalf (`invokedBy`), changes that failed, and
signing in are not changes and aren't counted.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from preflight.core.findings import Confidence, Finding, Resource, Severity
from preflight.core.scan import ScanContext
from preflight.modules.base import Check
from preflight.modules.bus_factor.common import ACCOUNT, GLOBAL, MODULE, listing, plural

#: The shortest window worth judging. A fortnight can be one person's
#: on-call week; a month is a pattern. `--days` can widen it.
MIN_WINDOW_DAYS = 30

#: CloudTrail's event history goes back ninety days and no further.
MAX_WINDOW_DAYS = 90

#: LookupEvents answers fifty events at a time, two requests a second. The
#: most recent thousand changes in a region say who's making them; reading
#: more would make a busy account's scan take minutes for the same answer.
MAX_EVENTS_PER_REGION = 1_000

#: Fewer changes by hand than this and there's no pattern to report - and an
#: account mostly changed by automation is doing the right thing.
MIN_CHANGES = 20

#: The people who between them made this share of the changes are the ones
#: the account depends on.
KEY_SHARE = 0.9

#: Signing in, switching role and fetching tokens are writes to CloudTrail
#: but change nothing in the account.
NOT_CHANGES = frozenset(
    {
        "signin.amazonaws.com",
        "sts.amazonaws.com",
        "sso.amazonaws.com",
        "portal.sso.amazonaws.com",
    }
)

#: The role IAM Identity Center creates for each permission set.
SSO_ROLE_PREFIX = "AWSReservedSSO_"

#: Identity types that are always a person.
PERSON_TYPES = frozenset({"SAMLUser", "WebIdentityUser", "FederatedUser", "IdentityCenterUser"})

ROOT = "the root user"


@dataclass(frozen=True)
class Actor:
    """Who made a change, as far as the record can tell."""

    name: str
    person: bool


def changes_from_few_people(ctx: ScanContext) -> Iterator[Finding]:
    """One or two people behind nearly every change made by hand."""
    days = max(MIN_WINDOW_DAYS, min(MAX_WINDOW_DAYS, ctx.lookback_days))
    start = ctx.now - timedelta(days=days)
    people: Counter[str] = Counter()
    automation: Counter[str] = Counter()
    capped: list[str] = []
    seen: set[str] = set()
    has_password: dict[str, bool] = {}

    for region in ctx.regions:
        events = ctx.collect(
            "cloudtrail:LookupEvents",
            "Events",
            region=region,
            LookupAttributes=[{"AttributeKey": "ReadOnly", "AttributeValue": "false"}],
            StartTime=start,
            EndTime=ctx.now,
            PaginationConfig={"MaxItems": MAX_EVENTS_PER_REGION},
        )
        if len(events) >= MAX_EVENTS_PER_REGION:
            capped.append(region)
        for event in events:
            event_id = str(event.get("EventId") or "")
            if event_id and event_id in seen:
                continue
            seen.add(event_id)
            record = _record(event)
            if record is None or not _is_change(record):
                continue
            ctx.looked_at()
            actor = _actor(ctx, record, has_password)
            if actor is None:
                continue
            (people if actor.person else automation)[actor.name] += 1

    finding = _judge(people, automation, days, capped)
    if finding is not None:
        yield finding


def _record(event: Mapping[str, Any]) -> dict[str, Any] | None:
    """The full CloudTrail record LookupEvents carries as a JSON string."""
    raw = event.get("CloudTrailEvent")
    if not raw:
        return None
    try:
        record = json.loads(str(raw))
    except ValueError:
        return None
    return record if isinstance(record, dict) else None


def _is_change(record: Mapping[str, Any]) -> bool:
    """A write someone made that went through."""
    if record.get("errorCode"):
        return False
    if str(record.get("eventSource", "")) in NOT_CHANGES:
        return False
    return record.get("readOnly") is not True


def _actor(
    ctx: ScanContext, record: Mapping[str, Any], has_password: dict[str, bool]
) -> Actor | None:
    identity: Mapping[str, Any] = record.get("userIdentity") or {}
    if identity.get("invokedBy"):
        return None  # AWS acting on someone's behalf: whoever asked is counted elsewhere.
    kind = str(identity.get("type", ""))
    context: Mapping[str, Any] = identity.get("sessionContext") or {}
    console = str((context.get("attributes") or {}).get("sessionCredentialFromConsole")) == "true"
    arn = str(identity.get("arn") or "")

    if kind == "Root":
        return Actor(ROOT, person=True)
    if kind == "IAMUser":
        name = str(identity.get("userName") or arn.rsplit("/", 1)[-1])
        if not name:
            return None
        if console:
            return Actor(name, person=True)
        if name not in has_password:
            has_password[name] = _has_password(ctx, name)
        return Actor(name, person=has_password[name])
    if kind == "AssumedRole":
        role = str((context.get("sessionIssuer") or {}).get("userName") or "")
        session = arn.rsplit("/", 1)[-1] if arn.count("/") >= 2 else ""
        if role.startswith(SSO_ROLE_PREFIX) or console:
            return Actor(session or role, person=True) if (session or role) else None
        return Actor(role or session, person=False) if (role or session) else None
    if kind in PERSON_TYPES:
        name = str(identity.get("userName") or identity.get("principalId") or arn)
        return Actor(name.rsplit("/", 1)[-1], person=True) if name else None
    return None  # AWSService, AWSAccount and anything new: not one of yours.


def _has_password(ctx: ScanContext, user: str) -> bool:
    """Whether an IAM user can sign in to the console - the mark of a person."""
    from preflight.core import aws

    try:
        ctx.call("iam:GetLoginProfile", UserName=user)
    except aws.NotFound:
        return False
    return True


def _judge(
    people: Counter[str], automation: Counter[str], days: int, capped: list[str]
) -> Finding | None:
    total = sum(people.values())
    if total < MIN_CHANGES:
        return None
    ranked = people.most_common()
    key: list[tuple[str, int]] = []
    covered = 0
    for name, count in ranked:
        key.append((name, count))
        covered += count
        if covered >= KEY_SHARE * total:
            break
    if len(key) > 2:
        return None

    if len(ranked) == 1:
        title = "Every change made by hand came from one person"
    elif len(key) == 1:
        title = "One person makes nearly every change"
    else:
        title = "Two people make nearly every change"

    shares = "; ".join(
        f"{name} made {plural(count, 'change')} ({count / total:.0%})" for name, count in key
    )
    evidence = [
        f"{plural(total, 'change')} made by people in the last {days} days. {shares}.",
        "Nobody else made a change."
        if len(ranked) == 1
        else f"{plural(len(ranked), 'person', 'people')} made any change at all.",
    ]
    machine = sum(automation.values())
    if machine:
        roles = [name for name, _ in automation.most_common()]
        evidence.append(
            f"Another {plural(machine, 'change')} came from automation "
            f"({listing(roles)}), which doesn't go on holiday."
        )
    else:
        evidence.append("Nothing was changed by a pipeline or other automation.")
    if any(name == ROOT for name, _ in key):
        evidence.append("The root user is doing day-to-day work, which it shouldn't be.")
    if capped:
        evidence.append(
            f"Only the most recent {MAX_EVENTS_PER_REGION:,} changes were read in "
            f"{listing(capped)}."
        )

    main = key[0][0]
    return Finding(
        check="changes-from-few-people",
        module=MODULE,
        title=title,
        resource=Resource(id=ACCOUNT, kind="account:changes", region=GLOBAL),
        evidence=tuple(evidence),
        recommendation=(
            f"Make sure someone other than {main} can do what they do - the access and "
            "the know-how - and move the routine changes into code a pipeline applies, "
            "so the history is in a repository rather than in one person's memory."
        ),
        # Event history only holds management events, and a pipeline that
        # runs as a person's own credentials looks like that person.
        confidence=Confidence.MEDIUM,
        severity=Severity.MEDIUM if len(key) == 1 else Severity.LOW,
    )


CHANGES_FROM_FEW_PEOPLE = Check(
    key="changes-from-few-people",
    title="Changes that come from one or two people",
    looks_for=(
        "One or two people behind nine in ten of the changes made by hand in the "
        "last month, from CloudTrail's event history."
    ),
    actions=("cloudtrail:LookupEvents", "iam:GetLoginProfile"),
    run=changes_from_few_people,
)
