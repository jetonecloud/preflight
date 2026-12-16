"""Several accounts' scans, added up.

Each account still gets its own `ScanResult`, its own report and its own
export: that's the one to work from, and the one `preflight diff` compares.
This is the page in front of them, for the questions no single report can
answer - which account to start in, what it all comes to, and what's wrong in
more than one place.

That last one is the reason to look at accounts together. The same finding in
four accounts usually has one cause: a template, a module, a habit. Fixing it
there is one piece of work, and account by account it looks like four.

An account that couldn't be read is part of the overview too. A total that
quietly left one out would be wrong in the direction nobody checks.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from preflight import __version__
from preflight.core.findings import Finding, Severity, total_monthly
from preflight.core.naming import OVERVIEW_STEM
from preflight.core.report import HEADLINE_COUNT, ScanResult

if TYPE_CHECKING:  # pragma: no cover - typing only
    from preflight.modules.base import Check

#: Bump this when the JSON changes shape in a way a reader would notice.
SCHEMA_VERSION = 1

#: The command without the name of the accounts file.
REDACTED_COMMAND = "preflight scan --accounts <redacted>"


@dataclass(frozen=True)
class AccountScan:
    """One account that was read, and the files its report went to."""

    name: str
    result: ScanResult
    files: tuple[str, ...] = ()

    @property
    def incomplete(self) -> int:
        """Checks that were meant to run in this account and didn't."""
        return len(self.result.skipped) + len(self.result.failed)

    def redact(self, number: int) -> AccountScan:
        """The same scan of `account-1`, with nothing left to say who that is.

        One account at a time, because each one's files are written as soon
        as it's read. The accept file's path goes too: it's usually named
        after the account.
        """
        name = f"account-{number}"
        return replace(self, name=name, result=replace(self.result.redact(name), accept_file=""))


@dataclass(frozen=True)
class Unread:
    """One account that wasn't, and why."""

    name: str
    reason: str
    hint: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "reason": self.reason, "hint": self.hint}

    def redact(self, number: int) -> Unread:
        """Why it wasn't read is dropped rather than scrubbed: it's a sentence
        about a role or a profile, and those are named however people like."""
        return Unread(f"account-{number}", "It couldn't be read.")


@dataclass(frozen=True)
class Placed:
    """A finding, and the account it's in. Its ID alone doesn't say."""

    account: str
    finding: Finding


@dataclass(frozen=True)
class Shared:
    """One check that found something in more than one account."""

    check: Check
    accounts: tuple[str, ...]
    findings: tuple[Finding, ...]

    @property
    def monthly_usd(self) -> float | None:
        """What it comes to everywhere, or `None` if none of it is priced."""
        if all(finding.estimate is None for finding in self.findings):
            return None
        return total_monthly(self.findings)


@dataclass(frozen=True)
class Overview:
    """Every account one run was asked to scan."""

    scans: tuple[AccountScan, ...]
    unread: tuple[Unread, ...]
    started_at: datetime
    finished_at: datetime
    command: str = ""
    redacted: bool = False
    version: str = __version__

    @property
    def findings(self) -> tuple[Placed, ...]:
        """Every account's findings in one list, worst first."""
        placed = [
            Placed(scan.name, finding) for scan in self.scans for finding in scan.result.findings
        ]
        return tuple(sorted(placed, key=lambda item: (*item.finding.sort_key, item.account)))

    @property
    def headline(self) -> tuple[Placed, ...]:
        return self.findings[:HEADLINE_COUNT]

    @property
    def monthly_usd(self) -> float:
        return sum(scan.result.monthly_usd for scan in self.scans)

    @property
    def annual_usd(self) -> float:
        return self.monthly_usd * 12

    @property
    def priced(self) -> bool:
        return any(scan.result.priced for scan in self.scans)

    @property
    def by_severity(self) -> dict[str, int]:
        return {
            severity.value: sum(scan.result.by_severity[severity.value] for scan in self.scans)
            for severity in Severity
        }

    @property
    def accepted(self) -> int:
        return sum(len(scan.result.accepted) for scan in self.scans)

    @property
    def seconds(self) -> float:
        return max((self.finished_at - self.started_at).total_seconds(), 0.0)

    def ranked(self) -> tuple[AccountScan, ...]:
        """The accounts in the order to open their reports.

        High-severity findings first and money second, the other way round
        from findings within an account: a public database in a small account
        is a better place to start than idle volumes in a big one.
        """
        return tuple(
            sorted(
                self.scans,
                key=lambda scan: (
                    -scan.result.by_severity[Severity.HIGH.value],
                    -scan.result.monthly_usd,
                    -len(scan.result.findings),
                    scan.name,
                ),
            )
        )

    def shared(self) -> tuple[Shared, ...]:
        """Checks with findings in more than one account, the widest first."""
        checks: dict[str, Check] = {}
        accounts: dict[str, list[str]] = {}
        findings: dict[str, list[Finding]] = {}
        for scan in self.scans:
            for outcome in scan.result.outcomes:
                if not outcome.findings:
                    continue
                key = outcome.check.key
                checks.setdefault(key, outcome.check)
                accounts.setdefault(key, []).append(scan.name)
                findings.setdefault(key, []).extend(outcome.findings)
        found = [
            Shared(check, tuple(accounts[key]), tuple(findings[key]))
            for key, check in checks.items()
            if len(accounts[key]) > 1
        ]
        found.sort(
            key=lambda item: (
                -len(item.accounts),
                -(item.monthly_usd or 0.0),
                min(finding.level.rank for finding in item.findings),
                item.check.key,
            )
        )
        return tuple(found)

    # --- output -----------------------------------------------------------

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "preflight": {"version": self.version, "command": self.command},
            "started_at": self.started_at.isoformat(timespec="seconds"),
            "finished_at": self.finished_at.isoformat(timespec="seconds"),
            "redacted": self.redacted,
            "summary": {
                "accounts_read": len(self.scans),
                "accounts_not_read": len(self.unread),
                "findings": len(self.findings),
                "accepted": self.accepted,
                "by_severity": self.by_severity,
                "estimated_monthly_savings_usd": round(self.monthly_usd, 2),
                "estimated_annual_savings_usd": round(self.annual_usd, 2),
            },
            "accounts": [
                {
                    "name": scan.name,
                    "id": scan.result.account.id,
                    "regions": list(scan.result.regions),
                    "findings": len(scan.result.findings),
                    "accepted": len(scan.result.accepted),
                    "by_severity": scan.result.by_severity,
                    "estimated_monthly_savings_usd": round(scan.result.monthly_usd, 2),
                    "checks_not_run": scan.incomplete,
                    "files": list(scan.files),
                }
                for scan in self.ranked()
            ],
            "not_read": [entry.to_dict() for entry in self.unread],
            "start_here": [
                {"account": item.account, **item.finding.to_dict()} for item in self.headline
            ],
            "shared": [
                {
                    "check": item.check.key,
                    "title": item.check.title,
                    "accounts": list(item.accounts),
                    "findings": len(item.findings),
                    "estimated_monthly_savings_usd": (
                        round(item.monthly_usd, 2) if item.monthly_usd is not None else None
                    ),
                }
                for item in self.shared()
            ],
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2) + "\n"


def write(overview: Overview, directory: Path) -> Path:
    """Write the overview's JSON into `directory`, returning the path."""
    directory.mkdir(parents=True, exist_ok=True)
    when = overview.finished_at.strftime("%Y%m%d-%H%M%S")
    path = directory / f"{OVERVIEW_STEM}-{when}.json"
    path.write_text(overview.to_json(), encoding="utf-8")
    return path


def names(items: Sequence[str]) -> str:
    """`production`, `production and staging`, `production, staging and dev`."""
    if len(items) < 2:
        return "".join(items)
    return f"{', '.join(items[:-1])} and {items[-1]}"
