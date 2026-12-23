"""What every upgrades check has to decide the same way.

Mostly: how close is close. Support ends on a date AWS publishes years
ahead, so nearly everything in an account is going to run out eventually,
and a report that says so about all of it is a calendar, not a finding.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime

from preflight.modules.environment import production

MODULE = "upgrades"

#: How far ahead to mention a version that's still supported. Four months is
#: time to plan an upgrade, rehearse it, and not do it in the last week.
SOON_DAYS = 120

#: Inside a month, an upgrade nobody has started is late.
URGENT_DAYS = 30


def day(moment: datetime) -> str:
    """`31 July 2026`: spelled out, since 07/08 is two different days."""
    return f"{moment.day} {moment:%B %Y}"


def days_until(moment: datetime, now: datetime) -> float:
    return (moment - now).total_seconds() / 86400


def in_days(days: float) -> str:
    whole = max(int(days), 0)
    if whole == 0:
        return "today"
    return "tomorrow" if whole == 1 else f"in {whole} days"


def environment_caveat(tags: Mapping[str, str]) -> str | None:
    """A line for the evidence when the environment had to be guessed."""
    if production(tags):
        return None
    return (
        "Nothing tags it as production or otherwise. If it isn't production, tag it "
        "Environment=dev and it won't be reported unless it's costing extra."
    )


__all__ = [
    "MODULE",
    "SOON_DAYS",
    "URGENT_DAYS",
    "day",
    "days_until",
    "environment_caveat",
    "in_days",
]
