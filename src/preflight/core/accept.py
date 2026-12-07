"""Findings somebody has decided to live with, and why.

`preflight:ignore` on a resource is the first way to silence a finding, and
it has two limits. It needs write access to the account, which the person
running a read-only audit often hasn't got. And it needs a resource to hang
the tag on, which a finding about the account - one admin, a root user with
access keys - hasn't got either.

So there's a second way, and it lives next to the reports instead of in the
account: a `preflight.toml` listing the findings that have been accepted,
each with the reason, and optionally the date the decision should be looked
at again.

    [[accept]]
    finding = "bus-factor/admins-one-or-many/global/AdministratorAccess"
    reason = "One-person company until the seed round closes."
    until = 2027-03-01

An accepted finding isn't hidden. It's still found, still exported, and
listed in the report under its reason - it just stops counting towards the
totals and stops competing for the first three places. When `until` passes,
it comes back as an ordinary finding that says it was once accepted.

Nothing here talks to AWS. It reads a file, and filters what a scan found.
"""

from __future__ import annotations

import json
import re
import tomllib
from collections.abc import Sequence
from dataclasses import dataclass, replace
from datetime import date, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:  # pragma: no cover - typing only
    from preflight.core.findings import Finding
    from preflight.core.scan import CheckOutcome

#: The file a scan looks for in the directory it's run from.
ACCEPT_FILENAME = "preflight.toml"

#: The table every entry is an element of.
TABLE = "accept"

#: The keys an entry may have. Anything else is a typo worth stopping for:
#: an `untill` that's quietly ignored is an acceptance that never runs out.
KEYS = ("finding", "reason", "until", "by")

#: The two wildcards a pattern may use. Deliberately not the whole of
#: fnmatch: resource names can hold brackets, and nobody means a character
#: class by them.
WILDCARDS = "*?"

#: Findings about the account rather than a region are filed under this.
GLOBAL = "global"

HEADER = """\
# Findings this account has decided to live with, and why.
#
# Preflight reads this file from the directory a scan is run in. Everything
# listed here is still found and still reported, under "Accepted" - it's
# left out of the totals and out of the first three things to fix.
#
#   finding  the finding's ID, or a pattern: * and ? are wildcards
#   reason   why it's being accepted - required, and printed in the report
#   until    optional: the date it should be looked at again (YYYY-MM-DD)
#   by       optional: who decided
#
# Add one with: preflight accept <finding> --reason "..."
"""


class AcceptError(Exception):
    """An accept file that can't be read, or says something that can't be meant."""

    def __init__(self, message: str, hint: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.hint = hint


@dataclass(frozen=True)
class Acceptance:
    """One entry: which finding, why, and for how long."""

    finding: str
    reason: str
    until: date | None = None
    by: str | None = None

    @property
    def is_pattern(self) -> bool:
        return any(wildcard in self.finding for wildcard in WILDCARDS)

    def matches(self, finding_id: str) -> bool:
        """Whether this entry is about the finding with that ID."""
        if self.finding == finding_id:
            return True
        return self.is_pattern and _pattern(self.finding).fullmatch(finding_id) is not None

    def expired(self, today: date) -> bool:
        """Past its date. The day named is the last day it holds."""
        return self.until is not None and today > self.until

    @property
    def terms(self) -> str:
        """`until 1 March 2027, by maya` - or nothing, for an open-ended entry."""
        parts = []
        if self.until:
            parts.append(f"until {day(self.until)}")
        if self.by:
            parts.append(f"by {self.by}")
        return ", ".join(parts)

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding": self.finding,
            "reason": self.reason,
            "until": self.until.isoformat() if self.until else None,
            "by": self.by,
        }


def day(moment: date) -> str:
    """`1 March 2027`. No leading zero, on any platform."""
    return f"{moment.day} {moment:%B %Y}"


def _pattern(text: str) -> re.Pattern[str]:
    """A pattern as a regular expression: `*` is anything, `?` one character."""
    pieces = (".*" if char == "*" else "." if char == "?" else re.escape(char) for char in text)
    return re.compile("".join(pieces), re.DOTALL)


# --- reading the file -------------------------------------------------------


def parse(text: str, name: str = ACCEPT_FILENAME) -> tuple[Acceptance, ...]:
    """The entries in an accept file's text, in the order they're written."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise AcceptError(
            f"{name} isn't valid TOML ({exc}).",
            'Each entry is an [[accept]] table with finding = "..." and reason = "...".',
        ) from exc
    stray = [key for key in data if key != TABLE]
    if stray:
        raise AcceptError(
            f"{name} has something other than [[accept]] entries in it ('{stray[0]}').",
            "Preflight reads nothing else from this file, so it's probably a typo.",
        )
    entries = data.get(TABLE, [])
    if not isinstance(entries, list) or not all(isinstance(entry, dict) for entry in entries):
        raise AcceptError(
            f"{name} declares 'accept' as something other than a list of entries.",
            "Write each one under its own [[accept]] heading, double brackets and all.",
        )
    return tuple(_entry(entry, index, name) for index, entry in enumerate(entries, start=1))


def _entry(raw: dict[str, Any], index: int, name: str) -> Acceptance:
    where = f"Entry {index} in {name}"
    unknown = [key for key in raw if key not in KEYS]
    if unknown:
        raise AcceptError(
            f"{where} has a key Preflight doesn't know ('{unknown[0]}').",
            f"An entry can have: {', '.join(KEYS)}.",
        )
    finding = raw.get("finding")
    if not isinstance(finding, str) or not finding.strip():
        raise AcceptError(
            f"{where} doesn't say which finding it accepts.",
            'Add finding = "<the finding\'s ID>". preflight accept lists them.',
        )
    reason = raw.get("reason")
    if not isinstance(reason, str) or not reason.strip():
        raise AcceptError(
            f"{where} ({finding}) has no reason.",
            "The reason is the point: it's what the report prints instead of the "
            'finding. Add reason = "...".',
        )
    by = raw.get("by")
    if by is not None and (not isinstance(by, str) or not by.strip()):
        raise AcceptError(f"{where} ({finding}) has a 'by' that isn't a name.")
    return Acceptance(
        finding=finding.strip(),
        reason=reason.strip(),
        until=_until(raw.get("until"), f"{where} ({finding})"),
        by=by.strip() if by else None,
    )


def _until(value: Any, where: str) -> date | None:
    """A date out of a TOML date, a TOML datetime, or a quoted `YYYY-MM-DD`."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    if isinstance(value, str):
        try:
            return date.fromisoformat(value.strip())
        except ValueError:
            pass
    raise AcceptError(
        f"{where} has an 'until' that isn't a date ({value!r}).",
        "Write it as until = 2027-03-01.",
    )


def load(path: Path) -> tuple[Acceptance, ...]:
    """Read an accept file from disk."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise AcceptError(f"Couldn't read {path} ({exc.strerror or exc}).") from exc
    return parse(text, path.name)


# --- applying it to a scan ----------------------------------------------------


@dataclass(frozen=True)
class Accepted:
    """A finding, and the entry that accepts it."""

    finding: Finding
    acceptance: Acceptance

    def to_dict(self) -> dict[str, Any]:
        return {**self.finding.to_dict(), "accepted": self.acceptance.to_dict()}


@dataclass(frozen=True)
class Applied:
    """What an accept file did to one scan's findings."""

    #: The scan's outcomes, with the accepted findings taken out of them.
    outcomes: tuple[CheckOutcome, ...]
    #: Found, and accepted: reported under their reason, not counted.
    accepted: tuple[Accepted, ...] = ()
    #: Found, and accepted once - but the date has passed, so they count again.
    lapsed: tuple[Accepted, ...] = ()
    #: Entries that matched nothing, in a scan that looked where they point.
    #: Either the thing was fixed, or the ID has a typo in it.
    unused: tuple[Acceptance, ...] = ()


def apply(
    outcomes: Sequence[CheckOutcome],
    entries: Sequence[Acceptance],
    *,
    today: date,
    regions: Sequence[str] = (),
) -> Applied:
    """Take the accepted findings out of `outcomes`, and say what became of each entry.

    A finding is accepted by the first entry that matches it and is still in
    date. If the only entries that match have run out, it stays where it was
    with a line of evidence saying so: the decision was made for a while,
    and the while is over.
    """
    used: set[int] = set()
    accepted: list[Accepted] = []
    lapsed: list[Accepted] = []
    filtered: list[CheckOutcome] = []

    for outcome in outcomes:
        kept: list[Finding] = []
        taken = 0
        touched = False
        for finding in outcome.findings:
            live, stale = _match(finding.id, entries, today)
            if live is not None:
                used.add(live)
                accepted.append(Accepted(finding, entries[live]))
                taken += 1
            elif stale is not None:
                used.add(stale)
                lapsed.append(Accepted(finding, entries[stale]))
                kept.append(_reopened(finding, entries[stale]))
                touched = True
            else:
                kept.append(finding)
        if taken or touched:
            outcome = replace(outcome, findings=tuple(kept), accepted=outcome.accepted + taken)
        filtered.append(outcome)

    ran = {outcome.check.key for outcome in outcomes if outcome.ran}
    unused = tuple(
        entry
        for index, entry in enumerate(entries)
        if index not in used and _looked_for(entry, ran, regions)
    )
    return Applied(tuple(filtered), tuple(accepted), tuple(lapsed), unused)


def _match(
    finding_id: str, entries: Sequence[Acceptance], today: date
) -> tuple[int | None, int | None]:
    """The first entry in date that matches, and the first that's run out."""
    live = stale = None
    for index, entry in enumerate(entries):
        if not entry.matches(finding_id):
            continue
        if not entry.expired(today):
            live = index
            break
        if stale is None:
            stale = index
    return live, stale


def _reopened(finding: Finding, entry: Acceptance) -> Finding:
    """The finding again, saying it was accepted and no longer is."""
    assert entry.until is not None  # only an entry with a date can run out
    line = f'Accepted until {day(entry.until)} ("{entry.reason}"). That date has passed.'
    return replace(finding, evidence=(*finding.evidence, line))


def _looked_for(entry: Acceptance, ran: set[str], regions: Sequence[str]) -> bool:
    """Whether this scan would have found what `entry` accepts, had it been there.

    An entry that matched nothing is only worth mentioning if the scan
    looked: a cost-only scan says nothing about an accepted security
    finding, and neither does one that skipped its region. A finding's ID is
    `module/check/region/resource`, so the entry itself says where to look -
    unless the check or the region is a wildcard, in which case we can't
    tell and say nothing.
    """
    parts = entry.finding.split("/", 3)
    if len(parts) < 4:
        return False
    _module, check, region, _resource = parts
    if any(wildcard in check for wildcard in WILDCARDS) or check not in ran:
        return False
    if any(wildcard in region for wildcard in WILDCARDS):
        return False
    return region == GLOBAL or region in regions


# --- writing the file ---------------------------------------------------------


def _quoted(value: str) -> str:
    """A TOML basic string. JSON's escapes are a subset of TOML's."""
    return json.dumps(value, ensure_ascii=False).replace("\x7f", "\\u007f")


def render(entry: Acceptance) -> str:
    """One entry, as it's written in the file."""
    lines = [
        f"[[{TABLE}]]",
        f"finding = {_quoted(entry.finding)}",
        f"reason = {_quoted(entry.reason)}",
    ]
    if entry.until:
        lines.append(f"until = {entry.until.isoformat()}")
    if entry.by:
        lines.append(f"by = {_quoted(entry.by)}")
    return "\n".join(lines) + "\n"


def add(path: Path, entry: Acceptance) -> None:
    """Append an entry, creating the file - with its explanation - if need be.

    Appended as text rather than rewritten from what was parsed, so the
    comments somebody wrote next to their own entries survive.
    """
    if path.exists():
        existing = load(path)
        if any(other.finding == entry.finding for other in existing):
            raise AcceptError(
                f"{entry.finding} is already accepted in {path.name}.",
                "Take the old entry out first: preflight accept --remove <finding>",
            )
        text = path.read_text(encoding="utf-8")
        if text and not text.endswith("\n"):
            text += "\n"
    else:
        text = HEADER
    separator = "\n" if text.strip() else ""
    _write(path, text + separator + render(entry))


def remove(path: Path, finding: str) -> int:
    """Take out every entry for `finding`. Returns how many went."""
    load(path)  # refuse to edit a file we couldn't read back
    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    starts = [index for index, line in enumerate(lines) if line.strip() == f"[[{TABLE}]]"]
    if not starts:
        return 0
    kept = lines[: starts[0]]
    removed = 0
    for start, end in zip(starts, [*starts[1:], len(lines)], strict=True):
        block = lines[start:end]
        entries = parse("".join(block), path.name)
        if entries and entries[0].finding == finding:
            removed += 1
            # A comment written directly above the next entry belongs to it.
            trailing = _trailing_comments(block)
            kept.extend(trailing)
        else:
            kept.extend(block)
    if removed:
        _write(path, "".join(kept))
    return removed


def _trailing_comments(block: list[str]) -> list[str]:
    """The comment lines at the end of a block, which introduce the next one."""
    tail: list[str] = []
    for line in reversed(block):
        if line.strip().startswith("#"):
            tail.insert(0, line)
        else:
            break
    return tail


def _write(path: Path, text: str) -> None:
    try:
        path.write_text(text, encoding="utf-8")
    except OSError as exc:
        raise AcceptError(f"Couldn't write {path} ({exc.strerror or exc}).") from exc
