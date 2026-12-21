"""The thing you actually keep: one scan, written down.

`ScanResult` is the whole output of a scan - what was read, what was found,
what couldn't be read and why. The report you read is printed in the
terminal, in plain ASCII tables; the JSON written next to it is the stable
one, versioned, meant to be diffed between scans or fed to something else.

Both come off the same object, so they can't disagree, and neither fetches
anything: no fonts, no scripts, nothing that phones home.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass, field, replace
from datetime import date, datetime
from typing import TYPE_CHECKING, Any

from preflight import __version__
from preflight.core.accept import ACCEPT_FILENAME, Acceptance, Accepted
from preflight.core.accept import apply as apply_acceptances
from preflight.core.findings import (
    Finding,
    Severity,
    count_by_severity,
    rank,
    total_monthly,
)
from preflight.core.naming import REPORT_STEM
from preflight.core.pricing import PRICES_REVIEWED
from preflight.core.redact import ACCOUNT_PLACEHOLDER, Redactor
from preflight.core.scan import CheckOutcome
from preflight.core.spend import Spend
from preflight.modules.base import Module

if TYPE_CHECKING:  # pragma: no cover - typing only
    from preflight.core.session import Identity

#: Bump this when the JSON changes shape in a way a reader would notice.
#: Added fields don't count; renamed or removed ones do.
SCHEMA_VERSION = 1

#: How many findings the report leads with. Three is the product: the first
#: three things to fix, not a list of ninety things to feel bad about.
HEADLINE_COUNT = 3


@dataclass(frozen=True)
class Account:
    """The account a scan ran against, flattened so it can be redacted."""

    id: str
    arn: str
    kind: str = "unknown"
    is_preflight_role: bool = False
    #: What the accounts file calls it. One scanned on its own has no name.
    name: str | None = None

    @property
    def label(self) -> str:
        """What to call it in a report: `production (123456789012)`, or the ID."""
        return f"{self.name} ({self.id})" if self.name else self.id

    @classmethod
    def of(cls, identity: Identity, name: str | None = None) -> Account:
        return cls(
            id=identity.account_id,
            arn=identity.arn,
            kind=identity.kind,
            is_preflight_role=identity.is_preflight_role,
            name=name,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "identity_arn": self.arn,
            "identity_kind": self.kind,
            "is_preflight_role": self.is_preflight_role,
        }


@dataclass(frozen=True)
class ScanResult:
    """Everything one scan produced."""

    account: Account
    regions: tuple[str, ...]
    outcomes: tuple[CheckOutcome, ...]
    modules: tuple[Module, ...]
    started_at: datetime
    finished_at: datetime
    lookback_days: int
    credentials: str = ""
    command: str = ""
    spend: Spend | None = None
    notes: tuple[str, ...] = ()
    version: str = __version__
    demo: bool = False
    redacted: bool = False
    prices_reviewed: str = PRICES_REVIEWED
    #: Findings the account's accept file took out of the totals, each with
    #: the entry that did it. Found and reported, not counted.
    accepted: tuple[Accepted, ...] = ()
    #: Findings accepted once whose date has passed. They're in `findings`
    #: again; this is the record of why.
    lapsed: tuple[Accepted, ...] = ()
    #: Entries in the accept file that matched nothing this scan looked for.
    unused_acceptances: tuple[Acceptance, ...] = ()
    #: Where the accept file was read from, as the user would name it.
    accept_file: str = ""
    _findings: tuple[Finding, ...] | None = field(default=None, repr=False)

    # --- what was found ---------------------------------------------------

    @property
    def findings(self) -> tuple[Finding, ...]:
        """Every finding, worst first."""
        if self._findings is not None:
            return self._findings
        return rank([finding for outcome in self.outcomes for finding in outcome.findings])

    @property
    def headline(self) -> tuple[Finding, ...]:
        """The first few things to fix."""
        return self.findings[:HEADLINE_COUNT]

    @property
    def monthly_usd(self) -> float:
        return total_monthly(self.findings)

    @property
    def priced(self) -> bool:
        """Whether any finding carries a dollar figure.

        A scan of nothing but the Observability module can find plenty and
        price none of it, and "$0.00/month" would read as "nothing to save"
        rather than "not a question of money".
        """
        return any(finding.estimate is not None for finding in self.findings)

    @property
    def annual_usd(self) -> float:
        return self.monthly_usd * 12

    @property
    def by_severity(self) -> dict[str, int]:
        return count_by_severity(self.findings)

    @property
    def share_of_spend(self) -> float | None:
        """Monthly saving as a fraction of last month's bill."""
        return self.spend.share_of(self.monthly_usd) if self.spend else None

    # --- what happened ----------------------------------------------------

    @property
    def ran(self) -> tuple[CheckOutcome, ...]:
        return tuple(outcome for outcome in self.outcomes if outcome.ran)

    @property
    def clean(self) -> tuple[CheckOutcome, ...]:
        """Checks that ran and found nothing - the good news, and worth showing."""
        return tuple(outcome for outcome in self.outcomes if outcome.clean)

    @property
    def skipped(self) -> tuple[CheckOutcome, ...]:
        return tuple(outcome for outcome in self.outcomes if outcome.status == "skipped")

    @property
    def failed(self) -> tuple[CheckOutcome, ...]:
        return tuple(outcome for outcome in self.outcomes if outcome.status == "failed")

    @property
    def missing_actions(self) -> tuple[str, ...]:
        """IAM actions that stopped a check running, deduplicated and sorted."""
        return tuple(
            sorted({outcome.missing_action for outcome in self.skipped if outcome.missing_action})
        )

    @property
    def examined(self) -> int:
        return sum(outcome.examined for outcome in self.outcomes)

    @property
    def seconds(self) -> float:
        return max((self.finished_at - self.started_at).total_seconds(), 0.0)

    @property
    def complete(self) -> bool:
        """Whether every check ran. A report that says so has earned it."""
        return not self.skipped and not self.failed and not self.notes

    # --- grouping for the report -----------------------------------------

    def groups(self) -> list[dict[str, Any]]:
        """Findings grouped under the check that produced them, in module order."""
        grouped: list[dict[str, Any]] = []
        for outcome in self.outcomes:
            if not outcome.findings:
                continue
            findings = rank(outcome.findings)
            grouped.append(
                {
                    "check": outcome.check,
                    "outcome": outcome,
                    "findings": findings,
                    "monthly_usd": total_monthly(findings),
                    # A check that prices nothing - an alarm that pages
                    # nobody - shouldn't be headed "$0.00/month".
                    "priced": any(finding.estimate is not None for finding in findings),
                }
            )
        grouped.sort(key=lambda group: -group["monthly_usd"])
        return grouped

    # --- transforms -------------------------------------------------------

    def accepting(
        self,
        entries: Sequence[Acceptance],
        *,
        source: str = "",
        today: date | None = None,
    ) -> ScanResult:
        """The same scan with the account's accepted findings set aside.

        Everything that adds up - the headline, the totals, the severity
        counts - comes off `outcomes`, so taking the accepted findings out
        of those is the whole job. `today` is the day the scan finished
        unless told otherwise, so the report of a scan doesn't change with
        the day it's read.
        """
        applied = apply_acceptances(
            self.outcomes,
            entries,
            today=today or self.finished_at.date(),
            regions=self.regions,
        )
        return replace(
            self,
            outcomes=applied.outcomes,
            accepted=self.accepted + applied.accepted,
            lapsed=self.lapsed + applied.lapsed,
            unused_acceptances=applied.unused,
            accept_file=source,
            _findings=None,
        )

    @property
    def accepted_monthly_usd(self) -> float:
        """What the accepted findings would have added to the monthly figure."""
        return total_monthly([item.finding for item in self.accepted])

    def redact(self, account: str = ACCOUNT_PLACEHOLDER) -> ScanResult:
        """The same report with the account scrubbed out of it.

        `account` is what to call it instead, for a scan of several.
        """
        redactor = Redactor(True, account_id=self.account.id, placeholder=account)
        # Every name first, in the order the report lists them: evidence can
        # mention a resource whose own finding is further down.
        redactor.learn(
            (finding.resource.id, finding.resource.kind)
            for finding in (*self.findings, *(item.finding for item in self.accepted))
        )
        # Redact once, through the outcomes, then derive the flat list from
        # them - so a finding can't end up with one pseudonym in the headline
        # and another in its section.
        outcomes = tuple(
            replace(
                outcome,
                findings=tuple(finding.redacted(redactor) for finding in rank(outcome.findings)),
            )
            for outcome in self.outcomes
        )
        findings = [finding for outcome in outcomes for finding in outcome.findings]

        def scrubbed(item: Accepted) -> Accepted:
            """The finding redacted, and the entry with nothing left to identify it.

            The pattern is replaced by the redacted finding's own ID - it was
            written in terms of the real one - and whoever decided is dropped.
            """
            finding = item.finding.redacted(redactor)
            return Accepted(
                finding,
                replace(
                    item.acceptance,
                    finding=finding.id,
                    reason=redactor.text(item.acceptance.reason),
                    by=None,
                ),
            )

        return replace(
            self,
            account=Account(
                id=redactor.account(self.account.id),
                arn="<redacted>",
                kind=self.account.kind,
                is_preflight_role=self.account.is_preflight_role,
            ),
            outcomes=outcomes,
            notes=tuple(redactor.text(note) for note in self.notes),
            accepted=tuple(scrubbed(item) for item in self.accepted),
            lapsed=tuple(scrubbed(item) for item in self.lapsed),
            unused_acceptances=tuple(
                replace(
                    entry,
                    finding=redactor.text(entry.finding),
                    reason=redactor.text(entry.reason),
                    by=None,
                )
                for entry in self.unused_acceptances
            ),
            credentials="<redacted>",
            command=redactor.command(self.command),
            # Named after the account as often as not, unless it's the one
            # every scan looks for.
            accept_file=(
                self.accept_file if self.accept_file.removeprefix("./") == ACCEPT_FILENAME else ""
            ),
            redacted=True,
            _findings=rank(findings),
        )

    def filename_stem(self) -> str:
        """`preflight-report-123456789012-20261022-141500`."""
        when = self.finished_at.strftime("%Y%m%d-%H%M%S")
        account = self.account.id or "unknown"
        return f"{REPORT_STEM}-{account}-{when}"

    # --- output -----------------------------------------------------------

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "preflight": {"version": self.version, "command": self.command},
            "scan": {
                "started_at": _iso(self.started_at),
                "finished_at": _iso(self.finished_at),
                "duration_seconds": round(self.seconds, 1),
                "lookback_days": self.lookback_days,
                "regions": list(self.regions),
                "credentials": self.credentials,
                "redacted": self.redacted,
                "demo": self.demo,
                "prices_reviewed": self.prices_reviewed,
            },
            "account": self.account.to_dict(),
            "modules": [{"key": module.key, "name": module.name} for module in self.modules],
            "spend": self.spend.to_dict() if self.spend else None,
            "summary": {
                "findings": len(self.findings),
                "accepted": len(self.accepted),
                "by_severity": self.by_severity,
                "estimated_monthly_savings_usd": round(self.monthly_usd, 2),
                "estimated_annual_savings_usd": round(self.annual_usd, 2),
                "share_of_last_month_spend": (
                    round(self.share_of_spend, 4) if self.share_of_spend is not None else None
                ),
                "resources_examined": self.examined,
                "checks_run": len(self.ran),
                "checks_skipped": len(self.skipped),
                "checks_failed": len(self.failed),
            },
            "checks": [outcome.to_dict() for outcome in self.outcomes],
            "findings": [finding.to_dict() for finding in self.findings],
            # Found, but set aside by the account's accept file: the finding
            # as it would have been reported, and the entry that accepted it.
            "accepted": [item.to_dict() for item in self.accepted],
            "acceptances": {
                "file": self.accept_file or None,
                "lapsed": [
                    {"id": item.finding.id, **item.acceptance.to_dict()} for item in self.lapsed
                ],
                "unused": [entry.to_dict() for entry in self.unused_acceptances],
            },
            "notes": list(self.notes),
            "missing_actions": list(self.missing_actions),
        }

    def to_json(self, *, indent: int = 2) -> str:
        """Pretty by default: this file gets opened by people, not just tools."""
        return json.dumps(self.to_dict(), indent=indent, sort_keys=False) + "\n"


def _iso(moment: datetime) -> str:
    return moment.isoformat(timespec="seconds")


# --- presentation helpers (used by the terminal report) -------------------

#: What an unknown number looks like. ASCII, like everything else we print.
UNKNOWN = "-"


def money(amount: float | None, *, precise: bool = False) -> str:
    """`$1,284` for anything substantial, `$3.65` when the cents matter."""
    if amount is None:
        return UNKNOWN
    if precise or abs(amount) < 10:
        return f"${amount:,.2f}"
    return f"${amount:,.0f}"


def per_month(amount: float | None) -> str | None:
    """`$40/month`, or `None` for a finding that carries no dollar figure.

    Callers leave the figure out rather than print `-/month`: an unpriced
    finding isn't missing a number, it never had one.
    """
    return None if amount is None else f"{money(amount)}/month"


def percent(fraction: float | None) -> str:
    if fraction is None:
        return UNKNOWN
    if fraction < 0.01:
        return "under 1%"
    return f"{fraction:.0%}"


def plural(count: int, singular: str, many: str | None = None) -> str:
    return singular if count == 1 else (many or f"{singular}s")


def accepted_sentence(result: ScanResult) -> str | None:
    """What was set aside, said where the totals are - or `None` if nothing was.

    The same words in the terminal and on paper: a figure that leaves
    something out has to say so in the same breath.
    """
    count = len(result.accepted)
    if not count:
        return None
    where = f" in {result.accept_file}" if result.accept_file else ""
    worth = result.accepted_monthly_usd
    priced = f" ({money(worth)}/month between them)" if worth else ""
    was, is_not = ("was", "isn't") if count == 1 else ("were", "aren't")
    return f"{count} more {was} accepted{where} and {is_not} counted here{priced}."


#: How accepting works, for the section on how the numbers were worked out.
#: Only printed in a report that has something accepted in it.
ACCEPTED_METHOD_NOTE = (
    "Findings the account has accepted are still looked for and still "
    "listed, under Accepted, with the reason given. They're left out of "
    "every total and count in this report."
)


#: Severity to a terminal colour. Each one is always drawn with its word
#: next to it - the colour is the second signal, never the only one.
SEVERITY_STYLE: dict[str, str] = {
    Severity.HIGH.value: "red",
    Severity.MEDIUM.value: "yellow",
    Severity.LOW.value: "cyan",
}


def write(result: ScanResult, directory: Any) -> Any:
    """Write the JSON export into `directory`, returning the path."""
    from pathlib import Path

    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{result.filename_stem()}.json"
    path.write_text(result.to_json(), encoding="utf-8")
    return path
