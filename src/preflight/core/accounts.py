"""The accounts to scan, when there's more than one.

A company rarely has one AWS account for long: production gets its own, then
staging, then the one somebody opened for a demo and forgot. Scanning them
one command at a time works, and nobody does it twice.

So the list goes in a file, one entry to an account, each saying how to get
into it:

    [[account]]
    name = "production"
    role_arn = "arn:aws:iam::111111111111:role/PreflightReadOnlyRole"

    [[account]]
    name = "staging"
    profile = "acme-staging"

There are no credentials in it and no key to put one under: an entry names a
role to assume or a profile you're already logged in with. Reading is strict,
for the same reason it is for the accept file. A mistyped `regoins` that was
quietly ignored would be a scan of somewhere other than where you asked.

Nothing here talks to AWS.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

#: The table every entry is an element of.
TABLE = "account"

#: The keys an entry may have.
KEYS = ("name", "role_arn", "profile", "external_id", "regions", "accept_file")

ROLE_ARN = re.compile(r"arn:aws[a-z-]*:iam::\d{12}:role/\S+")

EXAMPLE = 'Each one is an [[account]] table with a name, and a role_arn = "..." or profile = "...".'


class AccountsError(Exception):
    """An accounts file that can't be read, or says something that can't be meant."""

    def __init__(self, message: str, hint: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.hint = hint


@dataclass(frozen=True)
class AccountEntry:
    """One account: what to call it, and how to get into it.

    With both a role and a profile, the profile is what assumes the role.
    """

    name: str
    role_arn: str | None = None
    profile: str | None = None
    external_id: str | None = None
    regions: tuple[str, ...] = ()
    #: Findings accepted in this account. Finding IDs don't carry an account,
    #: so an entry meant for one would match its neighbour's too: each
    #: account names its own file, or has none.
    accept_file: Path | None = None


def load(path: Path) -> tuple[AccountEntry, ...]:
    """The accounts a file lists, in the order it lists them."""
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        reason = getattr(exc, "strerror", None) or exc
        raise AccountsError(f"Couldn't read {path}: {reason}.") from exc
    return parse(text, path.name, directory=path.parent)


def parse(text: str, name: str, *, directory: Path) -> tuple[AccountEntry, ...]:
    """The entries in an accounts file's text. Paths are relative to `directory`."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise AccountsError(f"{name} isn't valid TOML ({exc}).", EXAMPLE) from exc
    stray = [key for key in data if key != TABLE]
    if stray:
        raise AccountsError(
            f"{name} has something other than [[account]] entries in it ('{stray[0]}').",
            EXAMPLE,
        )
    raw = data.get(TABLE, [])
    if not isinstance(raw, list) or not all(isinstance(entry, dict) for entry in raw):
        raise AccountsError(
            f"{name} declares 'account' as something other than a list of entries.",
            "Write each one under its own [[account]] heading, double brackets and all.",
        )
    if not raw:
        raise AccountsError(f"{name} doesn't list any accounts.", EXAMPLE)
    entries = tuple(
        _entry(entry, f"Entry {index} in {name}", directory)
        for index, entry in enumerate(raw, start=1)
    )
    _refuse_repeats(entries, name)
    return entries


def _entry(raw: dict[str, Any], where: str, directory: Path) -> AccountEntry:
    unknown = [key for key in raw if key not in KEYS]
    if unknown:
        raise AccountsError(
            f"{where} has a key Preflight doesn't know ('{unknown[0]}').",
            f"An entry can have: {', '.join(KEYS)}.",
        )
    name = _text(raw, "name", where)
    if name is None:
        raise AccountsError(
            f"{where} has no name.", 'Give it one to go by in the report: name = "production".'
        )
    where = f"'{name}'"
    role_arn = _text(raw, "role_arn", where)
    profile = _text(raw, "profile", where)
    external_id = _text(raw, "external_id", where)
    if role_arn is None and profile is None:
        raise AccountsError(f"{where} doesn't say how to get into the account.", EXAMPLE)
    if role_arn is not None and not ROLE_ARN.fullmatch(role_arn):
        raise AccountsError(
            f"{where} has a role_arn that isn't a role's ARN ('{role_arn}').",
            "It looks like arn:aws:iam::123456789012:role/PreflightReadOnlyRole.",
        )
    if external_id is not None and role_arn is None:
        raise AccountsError(
            f"{where} has an external_id and no role_arn.",
            "An external ID is only used when assuming a role.",
        )
    accept_file = _text(raw, "accept_file", where)
    return AccountEntry(
        name=name,
        role_arn=role_arn,
        profile=profile,
        external_id=external_id,
        regions=_regions(raw, where),
        accept_file=directory / Path(accept_file).expanduser() if accept_file else None,
    )


def _text(raw: dict[str, Any], key: str, where: str) -> str | None:
    """A string with something in it, or `None` if the key isn't there."""
    if key not in raw:
        return None
    value = raw[key]
    if not isinstance(value, str) or not value.strip():
        raise AccountsError(f"{where} has a {key} that isn't text.", f'Write it as {key} = "...".')
    return value.strip()


def _regions(raw: dict[str, Any], where: str) -> tuple[str, ...]:
    value = raw.get("regions", [])
    named = isinstance(value, list) and all(isinstance(v, str) and v.strip() for v in value)
    # An empty list could mean "none" or "all", so it isn't guessed at.
    if not named or ("regions" in raw and not value):
        raise AccountsError(
            f"{where} has regions that aren't a list of region names.",
            'Write it as regions = ["us-east-1", "eu-west-1"], or leave it out for all of them.',
        )
    return tuple(dict.fromkeys(region.strip() for region in value))


def _refuse_repeats(entries: tuple[AccountEntry, ...], name: str) -> None:
    """Two entries for one account would count everything in it twice."""
    names: set[str] = set()
    roles: dict[str, str] = {}
    for entry in entries:
        if entry.name.casefold() in names:
            raise AccountsError(
                f"{name} has two accounts called '{entry.name}'.",
                "The report tells them apart by name, so each needs its own.",
            )
        names.add(entry.name.casefold())
        if entry.role_arn is None:
            continue
        if entry.role_arn in roles:
            raise AccountsError(
                f"'{roles[entry.role_arn]}' and '{entry.name}' in {name} have the same role_arn.",
                "That's one account listed twice, and it would be counted twice.",
            )
        roles[entry.role_arn] = entry.name
