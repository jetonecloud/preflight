"""What running a command means, which matters more than how it's spelled.

Every command in a runbook is one of three things: it looks, it changes
something that can be changed back, or it can't be undone. The reader is
told which before the command, not after.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum

from preflight.core.findings import Finding
from preflight.runbook.commands import Command


class Effect(Enum):
    """What happens to the account when a step is run."""

    LOOK = "look"
    CHANGE = "change"
    PERMANENT = "permanent"


@dataclass(frozen=True)
class Step:
    """One thing to do, and the command that does it."""

    effect: Effect
    #: A sentence, in our words. Never a resource's name: those are other
    #: people's, and belong in the command where they're quoted.
    why: str
    command: Command

    def __post_init__(self) -> None:
        if self.command.read_only != (self.effect is Effect.LOOK):
            raise ValueError(
                f"{self.command.operation} is described as '{self.effect.value}', and it isn't"
            )


@dataclass(frozen=True)
class Recipe:
    """What to do about one finding, start to finish."""

    steps: tuple[Step, ...]
    #: How to take it back, or what's lost if it can't be.
    undo: str

    @property
    def permanent(self) -> bool:
        return any(step.effect is Effect.PERMANENT for step in self.steps)


#: What to do about a finding, or `None` when it's not a matter of commands.
Recipes = dict[str, Callable[[Finding], Recipe | None]]


def look(why: str, command: Command) -> Step:
    return Step(Effect.LOOK, why, command)


def change(why: str, command: Command) -> Step:
    return Step(Effect.CHANGE, why, command)


def permanent(why: str, command: Command) -> Step:
    return Step(Effect.PERMANENT, why, command)
