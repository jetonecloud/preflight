"""The runbook: a scan's findings, each with the commands that settle it.

Markdown rather than a script, on purpose. A script gets run from top to
bottom; these are a dozen separate decisions, some of which can't be taken
back, and each needs somebody to read what the first command printed before
running the second.

It's made from a scan's export, so it knows the account as it was that day.
That's why every recipe starts by looking.
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path
from typing import TYPE_CHECKING, Any

from preflight.core.findings import Finding, Severity
from preflight.core.markdown import code, text
from preflight.core.naming import RUNBOOK_STEM
from preflight.runbook.commands import Command
from preflight.runbook.recipes import recipe_for
from preflight.runbook.steps import Effect, Recipe

if TYPE_CHECKING:  # pragma: no cover - typing only
    from preflight.core.report import ScanResult

#: Bumped when a field is renamed or removed, not when one is added.
SCHEMA_VERSION = 1

#: How each step is introduced.
LABELS = {
    Effect.LOOK: "Look",
    Effect.CHANGE: "Change",
    Effect.PERMANENT: "Can't be undone",
}


class RunbookError(ValueError):
    """There's no runbook to be made of this, and why."""

    def __init__(self, message: str, hint: str | None = None) -> None:
        super().__init__(message)
        self.hint = hint


@dataclass(frozen=True)
class Entry:
    """One finding and what to run about it."""

    finding: Finding
    recipe: Recipe


@dataclass(frozen=True)
class Runbook:
    """Some or all of a scan's findings, worst first."""

    result: ScanResult
    entries: tuple[Entry, ...]
    #: Findings that take a person or a decision rather than a command.
    by_hand: tuple[Finding, ...]

    @property
    def permanent(self) -> int:
        return sum(entry.recipe.permanent for entry in self.entries)

    def related(self, entry: Entry) -> tuple[int, ...]:
        """The numbers of the other entries about the same resource.

        A database can be both idle and without backups. Doing the second
        after deleting it for the first is a waste of an afternoon.
        """

        def key(finding: Finding) -> tuple[str, str, str]:
            # The service, since a database is `rds:db` to one check and
            # `rds:instance` to another, and "us-east-1" is a setting of two.
            resource = finding.resource
            return resource.kind.split(":")[0], resource.region, resource.id

        return tuple(
            number
            for number, other in enumerate(self.entries, start=1)
            if other is not entry and key(other.finding) == key(entry.finding)
        )

    def filename(self) -> str:
        when = self.result.finished_at.strftime("%Y%m%d-%H%M%S")
        return f"{RUNBOOK_STEM}-{self.result.account.id or 'unknown'}-{when}.md"

    def to_json(self) -> str:
        return json.dumps(_as_dict(self), indent=2, ensure_ascii=False) + "\n"


def build(
    result: ScanResult, *, which: Sequence[str] = (), at_least: Severity | None = None
) -> Runbook:
    """A runbook for a scan's open findings, or for the ones asked for.

    Accepted findings are left out: somebody decided to keep those.
    """
    if result.redacted:
        raise RunbookError(
            "That scan is redacted: the names in it are made up, and so would the commands be.",
            "Use the export the scan wrote, before it was redacted.",
        )
    findings = result.findings
    if which:
        wanted: set[str] = set()
        for needle in which:
            hits = {finding.id for finding in findings if _matches(needle, finding)}
            if not hits:
                raise RunbookError(
                    f"Nothing open in that scan matches '{needle}'.",
                    "Name a resource, a check, or part of a finding's ID.",
                )
            wanted |= hits
        findings = tuple(finding for finding in findings if finding.id in wanted)
    if at_least is not None:
        findings = tuple(finding for finding in findings if finding.level.rank <= at_least.rank)

    entries: list[Entry] = []
    by_hand: list[Finding] = []
    for finding in findings:
        recipe = recipe_for(finding)
        if recipe is None:
            by_hand.append(finding)
        else:
            entries.append(Entry(finding, recipe))
    return Runbook(result, tuple(entries), tuple(by_hand))


def _matches(needle: str, finding: Finding) -> bool:
    """A whole ID or part of one, a resource's name, or a pattern over IDs."""
    wanted = needle.casefold()
    identifier = finding.id.casefold()
    if "*" in wanted or "?" in wanted:
        return fnmatchcase(identifier, wanted)
    return wanted in identifier or wanted in (finding.resource.name or "").casefold()


# --- as Markdown ------------------------------------------------------------


def markdown(runbook: Runbook) -> str:
    """The whole runbook. Anything off the scan is escaped, as in the report."""
    sections = [_top(runbook)]
    if runbook.entries:
        sections.append(_index(runbook))
        sections += [
            _entry(runbook, number, entry) for number, entry in enumerate(runbook.entries, start=1)
        ]
    if runbook.by_hand:
        sections.append(_by_hand(runbook.by_hand))
    return "\n\n".join("\n".join(lines) for lines in sections) + "\n"


def write(runbook: Runbook, directory: Path) -> Path:
    """Write the Markdown into `directory`, returning where it went."""
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / runbook.filename()
    path.write_text(markdown(runbook), encoding="utf-8")
    return path


def _top(runbook: Runbook) -> list[str]:
    result = runbook.result
    when = result.finished_at.strftime("%d %B %Y at %H:%M UTC")
    lines = [
        f"# Runbook: account {code(result.account.label)}",
        "",
        f"What to run about what Preflight found on {when}. Preflight has run none of it, and "
        "can't: its role only reads.",
    ]
    if result.demo:
        lines += ["", "> **Sample data.** This account is made up, so these would all fail."]
    if not runbook.entries:
        return lines
    lines += [
        "",
        "- **One at a time.** Read what each command prints before running the next.",
        "- **Look first.** The account may have changed since the scan.",
        "- **Fill in** anything in `<angle brackets>`. Preflight doesn't know it.",
        "- **Use your own credentials**, not Preflight's role. The commands are for bash or zsh.",
        "- **If a template made it**, change it there: Terraform or CloudFormation would "
        "undo a change made here, or fail on it.",
    ]
    if result.account.id:
        identity = Command("sts", "GetCallerIdentity", query="Account")
        lines += [
            "",
            f"Before anything else, check you're in the right account. This should print "
            f"{code(result.account.id)}:",
            "",
            *_fenced(str(identity)),
        ]
    return lines


def _index(runbook: Runbook) -> list[str]:
    lines = [
        "## What's here",
        "",
        "| # | Finding | Resource | Severity | Can it be undone? |",
        "| ---: | :--- | :--- | :--- | :--- |",
    ]
    for number, entry in enumerate(runbook.entries, start=1):
        finding = entry.finding
        lines.append(
            f"| {number} | {text(finding.title)} | {_resource(finding)} | "
            f"{finding.level.label} | {'**Not all of it**' if entry.recipe.permanent else 'Yes'} |"
        )
    return lines


def _entry(runbook: Runbook, number: int, entry: Entry) -> list[str]:
    from preflight.core.report import per_month

    finding, recipe = entry.finding, entry.recipe
    facts = [_resource(finding), code(finding.resource.region), f"{finding.level.label} severity"]
    saving = per_month(finding.monthly_usd)
    if saving:
        facts.append(f"saves about {text(saving)}")
    lines = [
        f"## {number}. {text(finding.title)}",
        "",
        ", ".join(facts),
        "",
        text(finding.recommendation),
    ]
    related = runbook.related(entry)
    if related:
        others = ", ".join(str(other) for other in related)
        lines += ["", f"**Same resource as {others}.** Read them together before starting."]
    for step in recipe.steps:
        lines += ["", f"**{LABELS[step.effect]}.** {text(step.why)}"]
        if step.command.fills:
            lines[-1] += " Fill in " + ", ".join(code(fill) for fill in step.command.fills) + "."
        lines += ["", *_fenced(str(step.command))]
    lines += ["", f"**To undo:** {text(recipe.undo)}"]
    return lines


def _by_hand(findings: Sequence[Finding]) -> list[str]:
    lines = ["## No command for these", "", "They take a decision, a person or a project.", ""]
    for finding in findings:
        lines.append(
            f"- **{text(finding.title)}**, {_resource(finding)} in "
            f"{code(finding.resource.region)}: {text(finding.recommendation)}"
        )
    return lines


def _resource(finding: Finding) -> str:
    resource = finding.resource
    if resource.name:
        return f"{text(resource.name)} ({code(resource.id)})"
    return code(resource.id)


def _fenced(command: str) -> list[str]:
    """A code block no command can close early, whatever's named in it."""
    longest = max((len(run) for run in re.findall(r"`+", command)), default=0)
    fence = "`" * max(3, longest + 1)
    return [f"{fence}sh", command, fence]


# --- as JSON ----------------------------------------------------------------


def _as_dict(runbook: Runbook) -> dict[str, Any]:
    result = runbook.result
    return {
        "schema_version": SCHEMA_VERSION,
        "account": result.account.id,
        "scanned_at": result.finished_at.isoformat(),
        "demo": result.demo,
        "findings": [
            {
                **_finding(entry.finding),
                "steps": [
                    {
                        "effect": step.effect.value,
                        "why": step.why,
                        "command": str(step.command),
                        "fill_in": list(step.command.fills),
                    }
                    for step in entry.recipe.steps
                ],
                "undo": entry.recipe.undo,
                "permanent": entry.recipe.permanent,
            }
            for entry in runbook.entries
        ],
        "by_hand": [_finding(finding) for finding in runbook.by_hand],
    }


def _finding(finding: Finding) -> dict[str, Any]:
    return {
        "id": finding.id,
        "title": finding.title,
        "severity": finding.level.value,
        "region": finding.resource.region,
        "resource": finding.resource.id,
        "recommendation": finding.recommendation,
    }
