"""Resources nobody has put their name to.

The question an incident asks first is "whose is this?", and the account
only knows if someone wrote it down. Most teams write it down as a tag -
`Owner`, `Team`, `Contact` - and most accounts have a long tail of things
created before the habit, or by someone in a hurry.

Preflight reads the tagging API in every scanned region and looks for a tag
that names an owner. Two findings are possible: the account has a
convention and some resources don't follow it, or nothing in the account
names an owner at all.

What isn't reported: anything a CloudFormation stack manages (the stack
and its template are a record of who made it), anything tagged as
non-production, and anything tagged `preflight:ignore`. The tagging API
only returns resources that are or have been tagged, so a resource that
has never had a tag can't be seen - the finding says so.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterator, Mapping
from typing import Any

from preflight.core.findings import Confidence, Finding, Resource, Severity
from preflight.core.scan import ScanContext, ignored, name_of
from preflight.modules.base import Check
from preflight.modules.bus_factor.common import ACCOUNT, GLOBAL, MODULE, listing, plural
from preflight.modules.environment import non_production, production

#: Tag keys that name who to ask, once lower-cased with separators dropped.
#: Anything containing "owner" counts too: `OwnerEmail`, `technical-owner`.
OWNER_KEYS = frozenset(
    {"team", "contact", "maintainer", "maintainers", "squad", "createdby", "creator"}
)

#: The tag CloudFormation puts on everything a stack creates.
STACK_TAG = "aws:cloudformation:stack-name"

#: What a resource is when its ARN only names it: `arn:aws:sqs:...:queue-name`.
BARE_KINDS = {"s3": "s3 bucket", "sqs": "sqs queue", "sns": "sns topic"}

#: Below this many tagged resources, an account with no owner tags is too
#: small for it to matter: everyone knows whose everything is.
MIN_RESOURCES = 10

_SEPARATORS = re.compile(r"[^a-z0-9]")


def owner_key(tags: Mapping[str, str]) -> str | None:
    """The tag key that names an owner, if one does and has a value."""
    for key, value in tags.items():
        if key.startswith("aws:") or not str(value).strip():
            continue
        folded = _SEPARATORS.sub("", key.lower())
        if "owner" in folded or folded in OWNER_KEYS:
            return key
    return None


def kind_of(arn: str) -> str:
    """`arn:aws:ec2:...:instance/i-1` -> `ec2 instance`, `arn:aws:s3:::b` -> `s3 bucket`."""
    parts = arn.split(":", 5)
    if len(parts) < 6:
        return "resource"
    service, rest = parts[2], parts[5]
    for separator in ("/", ":"):
        if separator in rest:
            return f"{service} {rest.split(separator, 1)[0]}"
    return BARE_KINDS.get(service, service)


def resources_without_owners(ctx: ScanContext) -> Iterator[Finding]:
    """Resources with no tag saying who owns them."""
    keys: Counter[str] = Counter()
    unowned: list[tuple[str, Mapping[str, str]]] = []
    seen: set[str] = set()
    owned = managed = 0

    for region in ctx.regions:
        for item in ctx.collect("tag:GetResources", "ResourceTagMappingList", region=region):
            arn = str(item.get("ResourceARN") or "")
            if not arn or arn in seen:
                continue
            seen.add(arn)
            tags = _tags(item.get("Tags"))
            if ignored(tags) or non_production(tags):
                continue
            ctx.looked_at()
            if STACK_TAG in tags:
                managed += 1
                continue
            key = owner_key(tags)
            if key is not None:
                owned += 1
                keys[key] += 1
            else:
                unowned.append((arn, tags))

    if not unowned:
        return
    if owned:
        yield _off_convention(keys, owned, unowned, managed)
    elif len(unowned) >= MIN_RESOURCES:
        yield _no_convention(unowned, managed)


def _tags(raw: Any) -> dict[str, str]:
    return {str(tag.get("Key")): str(tag.get("Value", "")) for tag in raw or () if tag.get("Key")}


def _describe(unowned: list[tuple[str, Mapping[str, str]]], managed: int) -> list[str]:
    """What the unowned resources are, and what wasn't counted."""
    kinds = Counter(kind_of(arn) for arn, _ in unowned)
    examples = [name_of(tags) or arn.rsplit("/", 1)[-1].rsplit(":", 1)[-1] for arn, tags in unowned]
    evidence = [
        "By type: " + ", ".join(f"{count} {kind}" for kind, count in kinds.most_common(5)) + ".",
        f"For example: {listing(examples, 5)}.",
    ]
    live = sum(1 for _, tags in unowned if production(tags))
    if live:
        verb = "is" if live == 1 else "are"
        evidence.append(f"{live:,} of them {verb} tagged as production.")
    if managed:
        verb = "was" if managed == 1 else "were"
        evidence.append(
            f"{plural(managed, 'resource')} managed by CloudFormation {verb}n't counted: "
            "the stack is a record of who made it."
        )
    evidence.append(
        "Resources that have never had a tag don't show up in the tagging API, so "
        "there may be more."
    )
    return evidence


def _severity(unowned: list[tuple[str, Mapping[str, str]]]) -> Severity:
    """Higher when something production-tagged has nobody's name on it."""
    return Severity.MEDIUM if any(production(tags) for _, tags in unowned) else Severity.LOW


def _off_convention(
    keys: Counter[str],
    owned: int,
    unowned: list[tuple[str, Mapping[str, str]]],
    managed: int,
) -> Finding:
    key = keys.most_common(1)[0][0]
    total = owned + len(unowned)
    evidence = [
        f"{owned:,} of {plural(total, 'tagged resource')} name an owner, most with "
        f"the {key} tag. {len(unowned):,} don't.",
        *_describe(unowned, managed),
    ]
    return Finding(
        check="resources-without-owners",
        module=MODULE,
        title=f"{plural(len(unowned), 'resource')} with no owner",
        resource=Resource(id=ACCOUNT, kind="account:resources", region=GLOBAL),
        evidence=tuple(evidence),
        recommendation=(
            f"Tag them with {key} like the rest, then make the tag required - a tag "
            "policy in AWS Organizations, or a default in your infrastructure code - so "
            "new resources can't arrive without one."
        ),
        confidence=Confidence.HIGH,
        severity=_severity(unowned),
    )


def _no_convention(unowned: list[tuple[str, Mapping[str, str]]], managed: int) -> Finding:
    evidence = [
        f"None of the {plural(len(unowned), 'tagged resource')} has an Owner, Team "
        "or Contact tag, or anything like one.",
        *_describe(unowned, managed),
    ]
    return Finding(
        check="resources-without-owners",
        module=MODULE,
        title="Nothing in the account says who owns it",
        resource=Resource(id=ACCOUNT, kind="account:resources", region=GLOBAL),
        evidence=tuple(evidence),
        recommendation=(
            "Pick one tag - Owner or Team - and put it on everything, production first. "
            "Default tags in your infrastructure code make it free for whatever comes next."
        ),
        confidence=Confidence.HIGH,
        severity=_severity(unowned),
    )


RESOURCES_WITHOUT_OWNERS = Check(
    key="resources-without-owners",
    title="Resources with no owner",
    looks_for=(
        "Tagged resources with no Owner, Team or Contact tag, outside CloudFormation "
        "and non-production environments."
    ),
    actions=("tag:GetResources",),
    run=resources_without_owners,
)
