"""Lambda functions on a runtime AWS has retired, or is about to.

A function on a retired runtime keeps answering, which is why nobody
notices. What stops is everything around it: first the security patches,
then, months later, the ability to change it at all. That second date is
the one that hurts, because it's found out about by somebody trying to
deploy a fix.

`lambda:ListFunctions` returns each function's environment variables along
with its runtime, and there's no way to ask it not to. They're dropped as
the answer is read: nothing here looks at them or keeps them.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from preflight.core.findings import Finding, Resource, Severity
from preflight.core.scan import ScanContext, ignored
from preflight.modules.base import Check
from preflight.modules.environment import confidence_for, non_production
from preflight.modules.upgrades.common import (
    MODULE,
    SOON_DAYS,
    day,
    days_until,
    environment_caveat,
    in_days,
)
from preflight.modules.upgrades.runtimes import RUNTIMES, RUNTIMES_REVIEWED, Runtime

CHECK = "functions-on-retired-runtimes"


def functions_on_retired_runtimes(ctx: ScanContext) -> Iterator[Finding]:
    """Functions whose runtime no longer gets patches, or soon won't."""
    for region in ctx.regions:
        for name, arn, identifier in _functions(ctx, region):
            ctx.looked_at()
            # No runtime: a container image, whose base image is its own affair.
            runtime = RUNTIMES.get(identifier)
            if runtime is None or days_until(runtime.deprecated_at, ctx.now) > SOON_DAYS:
                continue
            tags = dict(ctx.tags_for(region, arn))
            # Unlike the others, this never costs anything extra, so a
            # sandbox is never worth mentioning.
            if ignored(tags) or non_production(tags):
                continue
            yield _finding(ctx, region, name, arn, identifier, runtime, tags)


def _functions(ctx: ScanContext, region: str) -> list[tuple[str, str, str]]:
    """Name, ARN and runtime, and nothing else from the answer.

    Not cached, because the cache would hold on to everything else.
    """
    answer: list[dict[str, Any]] = ctx.collect(
        "lambda:ListFunctions", "Functions", region=region, cache=False
    )
    return [
        (
            str(function.get("FunctionName")),
            str(function.get("FunctionArn") or ""),
            str(function.get("Runtime") or ""),
        )
        for function in answer
    ]


def _finding(
    ctx: ScanContext,
    region: str,
    name: str,
    arn: str,
    identifier: str,
    runtime: Runtime,
    tags: dict[str, str],
) -> Finding:
    left = days_until(runtime.deprecated_at, ctx.now)
    until_blocked = days_until(runtime.updates_blocked_at, ctx.now)
    retired = day(runtime.deprecated_at)
    blocked = day(runtime.updates_blocked_at)

    if left > 0:
        title = f"{runtime.name} is retired {in_days(left)}"
        severity = Severity.LOW
        evidence = [
            f"Runs {identifier}. AWS stops patching it on {retired}, {in_days(left)}.",
            f"From {blocked}, the function's code and settings can't be changed until it's "
            "on a newer runtime.",
        ]
    elif until_blocked > 0:
        title = f"{runtime.name} no longer gets security patches"
        severity = Severity.MEDIUM
        evidence = [
            f"Runs {identifier}, which AWS retired on {retired}. It still answers, but the "
            "runtime may not be patched and AWS support won't help with it.",
            f"From {blocked}, {in_days(until_blocked)}, the function's code and settings "
            "can't be changed until it's on a newer runtime.",
        ]
    else:
        title = f"Can't be updated: {runtime.name} is retired"
        severity = Severity.HIGH
        evidence = [
            f"Runs {identifier}, which AWS retired on {retired}.",
            f"Since {blocked}, Lambda refuses changes to its code and settings, so a fix "
            "can't be deployed without moving to a newer runtime first.",
        ]
    evidence.append(f"Dates from AWS's runtime table, reviewed {RUNTIMES_REVIEWED}.")
    caveat = environment_caveat(tags)
    if caveat:
        evidence.append(caveat)

    return Finding(
        check=CHECK,
        module=MODULE,
        title=title,
        resource=Resource(
            id=name,
            kind="lambda:function",
            region=region,
            # A Name tag usually repeats the function's own name.
            name=tags["Name"] if tags.get("Name") not in (None, name) else None,
            arn=arn or ctx.arn("lambda", region, f"function:{name}"),
            tags=tags,
        ),
        evidence=tuple(evidence),
        recommendation=(
            f"Move it to {runtime.successor}. Deploy it under another name first and send it a "
            "real event: the runtime setting is one line, but its dependencies and bundled "
            "AWS SDK change too. If nothing has called it in months, delete it."
        ),
        severity=severity,
        confidence=confidence_for(tags),
    )


FUNCTIONS_ON_RETIRED_RUNTIMES = Check(
    key=CHECK,
    title="Functions on a retired runtime",
    looks_for="Lambda runtimes AWS no longer patches, and functions that can't be changed.",
    actions=("lambda:ListFunctions",),
    run=functions_on_retired_runtimes,
)
