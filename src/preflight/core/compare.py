"""Two scans of one account, side by side: what got fixed, and what's new.

The JSON export exists so this can be done. Every finding carries an ID that
is stable across scans - same check, same region, same resource, same
string - so a finding present last time and absent now has either been fixed
or stopped being looked at. Telling those two apart is most of the work here.

Nothing in this module talks to AWS. It reads two files a scan already wrote.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from preflight.core.report import SCHEMA_VERSION

#: The shape of `preflight diff --json`. Versioned on the same terms as the
#: scan export: added fields don't bump it, renamed or removed ones do.
DIFF_SCHEMA_VERSION = 1


class CompareError(Exception):
    """Two exports that can't be read, or can't be compared honestly."""

    def __init__(self, message: str, hint: str | None = None) -> None:
        super().__init__(message)
        self.hint = hint


@dataclass(frozen=True)
class Snapshot:
    """One JSON export, read back: just the parts a comparison needs."""

    path: Path | None
    account_id: str
    finished_at: datetime
    regions: tuple[str, ...]
    modules: tuple[str, ...]
    #: Check key to its status ("ran", "skipped", "failed"). A check that
    #: wasn't selected - `--only`, `--modules` - isn't in here at all.
    checks: dict[str, str]
    findings: dict[str, dict[str, Any]]
    redacted: bool = False
    demo: bool = False
    version: str = ""
    #: Findings the scan made and the account's accept file set aside, by
    #: ID. Exports from before accepting existed have none.
    accepted: dict[str, dict[str, Any]] = field(default_factory=dict)
    #: What the accounts file called it, if it was scanned from one.
    account_name: str | None = None

    def is_of(self, account: str) -> bool:
        """Whether this is a scan of `account`, given as its ID or its name."""
        names = {self.account_id.casefold(), (self.account_name or "").casefold()}
        return account.strip().casefold() in names - {""}

    @property
    def label(self) -> str:
        """`2026-11-25 09:44 UTC`, for headings."""
        return self.finished_at.strftime("%Y-%m-%d %H:%M UTC")

    @classmethod
    def from_dict(cls, data: Any, path: Path | None = None) -> Snapshot:
        name = path.name if path else "the export"
        if not isinstance(data, dict) or "schema_version" not in data:
            raise CompareError(
                f"{name} isn't a Preflight export.",
                "Pass the .json file a scan writes next to its report.",
            )
        version = data["schema_version"]
        if not isinstance(version, int) or version > SCHEMA_VERSION:
            raise CompareError(
                f"{name} was written by a newer Preflight (schema {version}).",
                "Upgrade Preflight to compare it.",
            )
        try:
            scan = data["scan"]
            findings = {item["id"]: item for item in data["findings"]}
            return cls(
                path=path,
                account_id=str(data["account"]["id"]),
                finished_at=datetime.fromisoformat(scan["finished_at"]),
                regions=tuple(scan["regions"]),
                modules=tuple(module["key"] for module in data["modules"]),
                checks={check["key"]: check["status"] for check in data["checks"]},
                findings=findings,
                redacted=bool(scan.get("redacted", False)),
                demo=bool(scan.get("demo", False)),
                version=str(data.get("preflight", {}).get("version", "")),
                accepted={item["id"]: item for item in data.get("accepted", ())},
                account_name=data["account"].get("name"),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise CompareError(
                f"{name} is missing part of a Preflight export ({exc}).",
                "It may have been edited by hand, or cut off while being written.",
            ) from exc


def load(path: Path) -> Snapshot:
    """Read a JSON export from disk."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise CompareError(f"Couldn't read {path} ({exc.strerror or exc}).") from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise CompareError(
            f"{path.name} isn't valid JSON (line {exc.lineno}).",
            "Pass the .json file a scan writes next to its report.",
        ) from exc
    return Snapshot.from_dict(data, path)


# --- matching two scans ---------------------------------------------------


def monthly(item: dict[str, Any]) -> float | None:
    """A finding's monthly figure as the export wrote it, or `None`."""
    value = item.get("estimated_monthly_savings_usd")
    return float(value) if value is not None else None


def _order(items: list[dict[str, Any]]) -> tuple[dict[str, Any], ...]:
    """Biggest saving first, then by ID - the order the report uses."""
    return tuple(sorted(items, key=lambda item: (-(monthly(item) or 0.0), item["id"])))


def _sum(items: tuple[dict[str, Any], ...]) -> float:
    return sum(monthly(item) or 0.0 for item in items)


@dataclass(frozen=True)
class Change:
    """One finding present in both scans, and what moved between them."""

    before: dict[str, Any]
    after: dict[str, Any]

    @property
    def id(self) -> str:
        return str(self.after["id"])

    @property
    def severity_changed(self) -> bool:
        return self.before.get("severity") != self.after.get("severity")

    @property
    def monthly_delta(self) -> float:
        return (monthly(self.after) or 0.0) - (monthly(self.before) or 0.0)

    @property
    def changed(self) -> bool:
        """Worse or better - a cent of rounding isn't either."""
        return self.severity_changed or abs(self.monthly_delta) >= 0.01


@dataclass(frozen=True)
class Unseen:
    """A finding one scan has and the other couldn't have seen, and why."""

    item: dict[str, Any]
    reason: str

    @property
    def id(self) -> str:
        return str(self.item["id"])


def blind_spot(item: dict[str, Any], scan: Snapshot, other: Snapshot) -> str | None:
    """Why `scan` couldn't have reported `item`, or `None` if it looked.

    `other` is the scan that did report it, which is how a region is told
    apart from a global resource: IAM users live in no region either scan
    listed, so a region missing from both says nothing about coverage.
    """
    module, check, region = item.get("module"), item.get("check"), item.get("resource", {})
    region = region.get("region") if isinstance(region, dict) else None
    if module not in scan.modules:
        return f"the {module} module wasn't run"
    status = scan.checks.get(str(check))
    if status is None:
        return f"{check} wasn't run"
    if status == "failed":
        return f"{check} failed"
    if status != "ran":
        return f"{check} was {status}"
    if region and region in other.regions and region not in scan.regions:
        return f"{region} wasn't scanned"
    return None


@dataclass(frozen=True)
class Comparison:
    """What happened to an account between two scans of it."""

    before: Snapshot
    after: Snapshot
    #: Present before, absent now, and the later scan looked where it was.
    fixed: tuple[dict[str, Any], ...]
    #: Absent before, present now.
    new: tuple[dict[str, Any], ...]
    #: Present in both.
    still_open: tuple[Change, ...]
    #: Present before, absent now - but the later scan didn't look where it
    #: was, so it may well still be there. Never counted as fixed.
    unverified: tuple[Unseen, ...] = ()
    #: Absent before, present now - but the earlier scan didn't look where it
    #: is, so it may have been there all along. Not counted as new.
    first_seen: tuple[Unseen, ...] = ()
    #: Open before, and in the later scan too - but set aside there by the
    #: account's accept file. Somebody decided about it; nobody fixed it.
    accepted: tuple[dict[str, Any], ...] = ()
    #: The files were given newest first and have been put the right way round.
    swapped: bool = False

    @property
    def changed(self) -> tuple[Change, ...]:
        return tuple(change for change in self.still_open if change.changed)

    @property
    def fixed_monthly(self) -> float:
        return _sum(self.fixed)

    @property
    def new_monthly(self) -> float:
        return _sum(self.new)

    @property
    def monthly_before(self) -> float:
        return sum(monthly(item) or 0.0 for item in self.before.findings.values())

    @property
    def monthly_after(self) -> float:
        return sum(monthly(item) or 0.0 for item in self.after.findings.values())

    @property
    def priced(self) -> bool:
        """Whether either scan put a price on anything."""
        everything = (*self.before.findings.values(), *self.after.findings.values())
        return any(monthly(item) is not None for item in everything)

    @property
    def accepted_monthly(self) -> float:
        return _sum(self.accepted)

    @property
    def unchanged(self) -> bool:
        return not self.fixed and not self.new and not self.changed and not self.accepted

    def to_dict(self) -> dict[str, Any]:
        """The comparison for a script: counts, money, and every finding by bucket."""

        def side(snapshot: Snapshot) -> dict[str, Any]:
            return {
                "path": str(snapshot.path) if snapshot.path else None,
                "finished_at": snapshot.finished_at.isoformat(timespec="seconds"),
                "regions": list(snapshot.regions),
                "modules": list(snapshot.modules),
                "findings": len(snapshot.findings),
            }

        def unseen(items: tuple[Unseen, ...]) -> list[dict[str, Any]]:
            return [{"finding": entry.item, "reason": entry.reason} for entry in items]

        return {
            "schema_version": DIFF_SCHEMA_VERSION,
            "account": {"id": self.after.account_id},
            "before": side(self.before),
            "after": side(self.after),
            "summary": {
                "fixed": len(self.fixed),
                "new": len(self.new),
                "still_open": len(self.still_open),
                "changed": len(self.changed),
                "accepted": len(self.accepted),
                "unverified": len(self.unverified),
                "first_seen": len(self.first_seen),
                "like_for_like": self.like_for_like,
                "priced": self.priced,
                "fixed_monthly_usd": round(self.fixed_monthly, 2),
                "new_monthly_usd": round(self.new_monthly, 2),
                "accepted_monthly_usd": round(self.accepted_monthly, 2),
                "open_monthly_usd_before": round(self.monthly_before, 2),
                "open_monthly_usd_after": round(self.monthly_after, 2),
            },
            "fixed": list(self.fixed),
            "new": list(self.new),
            "accepted": list(self.accepted),
            "changed": [
                {
                    "id": change.id,
                    "severity": {
                        "before": change.before.get("severity"),
                        "after": change.after.get("severity"),
                    },
                    "monthly_usd": {
                        "before": monthly(change.before),
                        "after": monthly(change.after),
                    },
                    "finding": change.after,
                }
                for change in self.changed
            ],
            "still_open": [change.id for change in self.still_open],
            "unverified": unseen(self.unverified),
            "first_seen": unseen(self.first_seen),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2) + "\n"

    @property
    def like_for_like(self) -> bool:
        """Whether both scans looked at the same things."""
        return not self.unverified and not self.first_seen


def check_comparable(first: Snapshot, second: Snapshot) -> None:
    """Refuse the pairs whose comparison would be wrong rather than empty."""
    if first.path and second.path and first.path.resolve() == second.path.resolve():
        raise CompareError(
            f"That's the same export twice ({first.path.name}).",
            "Pass an older scan and a newer one.",
        )
    if first.redacted or second.redacted:
        which = first if first.redacted else second
        name = which.path.name if which.path else "One of the exports"
        raise CompareError(
            f"{name} was redacted, so its findings can't be matched up.",
            "Redaction numbers resources per report - vol-1 in one scan isn't vol-1 "
            "in the next. Compare the exports written without --redact.",
        )
    if first.account_id != second.account_id:
        raise CompareError(
            f"These are scans of two different accounts "
            f"({first.account_id} and {second.account_id}).",
            "A comparison only means something for one account over time.",
        )


def compare(before: Snapshot, after: Snapshot) -> Comparison:
    """Match `before` and `after` finding by finding.

    The pair is checked first, and put in time order if it came newest
    first: "fixed" and "new" only mean something one way round.
    """
    check_comparable(before, after)
    swapped = before.finished_at > after.finished_at
    if swapped:
        before, after = after, before

    gone: list[dict[str, Any]] = []
    set_aside: list[dict[str, Any]] = []
    unverified: list[Unseen] = []
    for key, item in before.findings.items():
        if key in after.findings:
            continue
        if key in after.accepted:
            # Still there. The later scan found it and was told to set it
            # aside, which is a decision, not a fix - and not money saved.
            set_aside.append(after.accepted[key])
            continue
        reason = blind_spot(item, after, before)
        if reason:
            unverified.append(Unseen(item, reason))
        else:
            gone.append(item)

    arrived: list[dict[str, Any]] = []
    first_seen: list[Unseen] = []
    for key, item in after.findings.items():
        if key in before.findings or key in before.accepted:
            continue
        reason = blind_spot(item, before, after)
        if reason:
            first_seen.append(Unseen(item, reason))
        else:
            arrived.append(item)

    # A finding accepted last time and counted this time - the entry ran
    # out, or was taken away - was there all along, so it's still open
    # rather than new.
    earlier = {**before.accepted, **before.findings}
    both = [
        Change(before=earlier[key], after=item)
        for key, item in after.findings.items()
        if key in earlier
    ]
    both.sort(key=lambda change: (-(monthly(change.after) or 0.0), change.id))
    return Comparison(
        before=before,
        after=after,
        fixed=_order(gone),
        new=_order(arrived),
        still_open=tuple(both),
        accepted=_order(set_aside),
        unverified=tuple(sorted(unverified, key=lambda unseen: unseen.id)),
        first_seen=tuple(sorted(first_seen, key=lambda unseen: unseen.id)),
        swapped=swapped,
    )


# --- finding the scans to compare -------------------------------------------


def exports_in(directory: Path) -> list[Snapshot]:
    """Every readable, unredacted export in `directory`, oldest first.

    Files that aren't exports - or are, but can't be matched up - are passed
    over rather than refused: a directory of reports has PDFs in it too.
    """
    from preflight.core.naming import REPORT_STEM

    found: list[Snapshot] = []
    for path in sorted(directory.glob(f"{REPORT_STEM}-*.json")):
        try:
            snapshot = load(path)
        except CompareError:
            continue
        if not snapshot.redacted:
            found.append(snapshot)
    found.sort(
        key=lambda snapshot: (snapshot.finished_at, snapshot.path.name if snapshot.path else "")
    )
    return found


def exports_of(directory: Path, account: str) -> list[Snapshot]:
    """One account's exports, where a directory holds several accounts'."""
    everything = exports_in(directory)
    found = [snapshot for snapshot in everything if snapshot.is_of(account)]
    if not found:
        here = sorted({snapshot.account_name or snapshot.account_id for snapshot in everything})
        raise CompareError(
            f"No scan of '{account}' in {directory}.",
            f"There are scans of: {', '.join(here)}."
            if here
            else "Pass --in with the directory scans were written to.",
        )
    return found


def latest_pair(
    directory: Path, earlier: Snapshot | None = None, *, account: str | None = None
) -> tuple[Snapshot, Snapshot]:
    """The two scans to compare when they weren't both named.

    With nothing named: the newest export in `directory`, and the one before
    it for the same account - or of `account`, if that's given. With
    `earlier` named: that, and the newest export of its account written
    after it.
    """
    found = exports_of(directory, account) if account else exports_in(directory)
    if earlier is not None:
        later = [
            snapshot
            for snapshot in found
            if snapshot.account_id == earlier.account_id
            and snapshot.finished_at > earlier.finished_at
        ]
        if not later:
            raise CompareError(
                f"No later scan of {earlier.account_id} in {directory}.",
                "Run preflight scan again, or name the later export as well.",
            )
        return earlier, later[-1]
    if not found:
        raise CompareError(
            f"No Preflight exports in {directory}.",
            "Name two exports, or pass --in with the directory scans were written to.",
        )
    newest = found[-1]
    same = [snapshot for snapshot in found if snapshot.account_id == newest.account_id]
    if len(same) < 2:
        raise CompareError(
            f"Only one scan of {newest.account_id} in {directory}.",
            "Scan again after fixing something, then compare the two.",
        )
    return same[-2], same[-1]
