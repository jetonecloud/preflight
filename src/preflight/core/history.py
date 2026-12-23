"""Every scan of one account, in order: is it getting better, and what isn't.

`compare` answers what happened between two scans. This follows each finding
through all of them, which is what it takes to say how long something has
been open, or that it was fixed once already and came back.

The rule is the one `compare` keeps: a finding that's missing from a scan
was only fixed if that scan looked for it. One that didn't look is passed
over, so a skipped check neither closes a finding nor restarts its clock.

Nothing in this module talks to AWS. It reads files scans already wrote.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from preflight.core.compare import (
    CompareError,
    Snapshot,
    blind_spot,
    exports_in,
    exports_of,
    monthly,
)

#: The shape of `preflight history --json`. Versioned on the same terms as
#: the scan export: added fields don't bump it, renamed or removed ones do.
HISTORY_SCHEMA_VERSION = 1

SEVERITIES = ("high", "medium", "low")

OPEN = "open"
ACCEPTED = "accepted"
FIXED = "fixed"
#: Open the last time a scan looked, and the latest scan didn't look.
UNVERIFIED = "unverified"


@dataclass(frozen=True)
class Track:
    """One finding, followed through every scan."""

    #: As the last scan to see it wrote it.
    item: dict[str, Any]
    status: str
    #: The scan it has been there since. For one that came back, since then.
    since: datetime
    #: No scan before `since` looked for it, so it may well be older.
    at_least: bool
    last_seen: datetime
    #: Every scan that looked for it and found it gone.
    fixed_at: tuple[datetime, ...] = ()

    @property
    def id(self) -> str:
        return str(self.item["id"])

    @property
    def came_back(self) -> bool:
        """There now, and fixed at some point before."""
        return self.status != FIXED and bool(self.fixed_at)

    @property
    def days(self) -> int:
        """How long it was there, as far as the scans can say."""
        end = self.fixed_at[-1] if self.status == FIXED else self.last_seen
        return (end - self.since).days

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "status": self.status,
            "since": self.since.isoformat(timespec="seconds"),
            "at_least": self.at_least,
            "days": self.days,
            "last_seen": self.last_seen.isoformat(timespec="seconds"),
            "fixed_at": [moment.isoformat(timespec="seconds") for moment in self.fixed_at],
            "came_back": self.came_back,
            "finding": self.item,
        }


@dataclass
class Point:
    """One scan, and what had moved by the time it ran."""

    snapshot: Snapshot
    fixed: int = 0
    #: Not there when an earlier scan looked, those that came back included.
    new: int = 0
    #: There, and no earlier scan had looked. Always 0 for the first scan.
    first_seen: int = 0
    #: Open when last looked for, and not looked for by this scan - so the
    #: scan's own total is short of them.
    unseen: int = 0

    @property
    def high(self) -> int:
        return sum(item.get("severity") == "high" for item in self.snapshot.findings.values())

    @property
    def monthly(self) -> float:
        return sum(monthly(item) or 0.0 for item in self.snapshot.findings.values())

    def to_dict(self) -> dict[str, Any]:
        snapshot = self.snapshot
        return {
            "path": str(snapshot.path) if snapshot.path else None,
            "finished_at": snapshot.finished_at.isoformat(timespec="seconds"),
            "findings": len(snapshot.findings),
            "high": self.high,
            "accepted": len(snapshot.accepted),
            "open_monthly_usd": round(self.monthly, 2),
            "fixed": self.fixed,
            "new": self.new,
            "first_seen": self.first_seen,
            "unseen": self.unseen,
        }


@dataclass(frozen=True)
class History:
    """What every scan of an account adds up to."""

    points: tuple[Point, ...]
    tracks: tuple[Track, ...]

    @property
    def latest(self) -> Snapshot:
        return self.points[-1].snapshot

    def having(self, status: str) -> tuple[Track, ...]:
        return tuple(track for track in self.tracks if track.status == status)

    @property
    def open(self) -> tuple[Track, ...]:
        """What the latest scan left open, longest first."""
        return self.having(OPEN)

    @property
    def came_back(self) -> tuple[Track, ...]:
        """Open now, and fixed before. A fix that doesn't hold has a cause."""
        return tuple(track for track in self.open if track.came_back)

    @property
    def fixed_monthly(self) -> float:
        """What was fixed and has stayed fixed, at its last known figure."""
        return sum(monthly(track.item) or 0.0 for track in self.having(FIXED))

    @property
    def priced(self) -> bool:
        return any(monthly(track.item) is not None for track in self.tracks)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": HISTORY_SCHEMA_VERSION,
            "account": {"id": self.latest.account_id, "name": self.latest.account_name},
            "summary": {
                "scans": len(self.points),
                "open": len(self.open),
                "accepted": len(self.having(ACCEPTED)),
                "fixed": len(self.having(FIXED)),
                "unverified": len(self.having(UNVERIFIED)),
                "came_back": len(self.came_back),
                "fixed_monthly_usd": round(self.fixed_monthly, 2),
                "open_monthly_usd": round(self.points[-1].monthly, 2),
            },
            "scans": [point.to_dict() for point in self.points],
            "findings": [track.to_dict() for track in self.tracks],
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2) + "\n"


def build(snapshots: Sequence[Snapshot]) -> History:
    """Follow every finding through `snapshots`: one account's, in any order."""
    ordered = sorted(snapshots, key=lambda snapshot: snapshot.finished_at)
    points = tuple(Point(snapshot) for snapshot in ordered)
    ids = dict.fromkeys(
        key for snapshot in ordered for key in (*snapshot.findings, *snapshot.accepted)
    )
    tracks = [_follow(key, points) for key in ids]
    tracks.sort(key=_longest_first)
    return History(points=points, tracks=tuple(tracks))


def _longest_first(track: Track) -> tuple[Any, ...]:
    """Earliest start first, then the most serious.

    Everything the first scan found starts on the same day, so what breaks
    the tie decides most of the list. Severity does, before money: a forgotten
    IP address costs something, and an open port usually doesn't.
    """
    severity = str(track.item.get("severity"))
    rank = SEVERITIES.index(severity) if severity in SEVERITIES else len(SEVERITIES)
    return (track.since, rank, -(monthly(track.item) or 0.0), track.id)


def _follow(key: str, points: Sequence[Point]) -> Track:
    """One finding's way through the scans, counting what moved as it goes."""
    first = next(
        index for index, point in enumerate(points) if _sighting(key, point.snapshot) is not None
    )
    seen_in = points[first].snapshot
    item = _sighting(key, seen_in) or {}
    # Whether any scan before the first sighting would have reported it.
    looked = any(blind_spot(item, point.snapshot, seen_in) is None for point in points[:first])
    # Set aside from the start isn't an arrival: somebody had decided already.
    if first and key in seen_in.findings:
        if looked:
            points[first].new += 1
        else:
            points[first].first_seen += 1

    since, at_least = seen_in.finished_at, not looked
    fixed_at: list[datetime] = []
    present, verified = True, True
    for point in points[first + 1 :]:
        scan = point.snapshot
        found = _sighting(key, scan)
        if found is not None:
            if not present:
                since, at_least = scan.finished_at, False
                point.new += key in scan.findings
            item, seen_in, present, verified = found, scan, True, True
        elif not present:
            continue
        elif blind_spot(item, scan, seen_in) is not None:
            verified = False
            point.unseen += key in seen_in.findings
        else:
            present = False
            fixed_at.append(scan.finished_at)
            # As in a comparison: something set aside and then gone was never
            # on the list to be fixed.
            point.fixed += key in seen_in.findings

    if not present:
        status = FIXED
    elif not verified:
        status = UNVERIFIED
    else:
        status = OPEN if key in seen_in.findings else ACCEPTED
    return Track(
        item=item,
        status=status,
        since=since,
        at_least=at_least,
        last_seen=seen_in.finished_at,
        fixed_at=tuple(fixed_at),
    )


def _sighting(key: str, scan: Snapshot) -> dict[str, Any] | None:
    """The finding as this scan wrote it, counted or set aside."""
    return scan.findings.get(key) or scan.accepted.get(key)


def load(directory: Path, account: str | None = None) -> History:
    """Every scan in `directory` of `account`, or of the last one scanned."""
    found = exports_of(directory, account) if account else exports_in(directory)
    if not found:
        raise CompareError(
            f"No Preflight exports in {directory}.",
            "Pass --in with the directory scans were written to.",
        )
    newest = found[-1]
    # An export copied under a second name is still one scan.
    scans = {
        snapshot.finished_at: snapshot
        for snapshot in found
        if snapshot.account_id == newest.account_id
    }
    if len(scans) < 2:
        raise CompareError(
            f"Only one scan of {newest.account_id} in {directory}.",
            "A history needs two or more. Keep the JSON export of each scan and it builds up.",
        )
    return build(list(scans.values()))
