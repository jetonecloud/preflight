"""Reading a scan back from the JSON it left behind.

The export holds everything the report was printed from, so the report can
be printed again: as a PDF for somebody who wasn't there, or redacted for
somebody who shouldn't see the account. Neither needs the account read a
second time, and a second reading wouldn't be the same scan anyway.

What comes back is a `ScanResult`, the same object a scan produces, so the
terminal report and the PDF can't tell the difference. The one thing it
can't do is run: its checks are what the export says about them, not code.

Nothing here talks to AWS.
"""

from __future__ import annotations

import json
import math
from collections.abc import Iterable
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any

from preflight.core.accept import Acceptance, Accepted
from preflight.core.findings import Confidence, Estimate, Finding, Resource, Severity
from preflight.core.report import SCHEMA_VERSION, Account, ScanResult
from preflight.core.scan import CheckOutcome
from preflight.core.spend import ServiceSpend, Spend
from preflight.modules.base import Check, Module

if TYPE_CHECKING:  # pragma: no cover - typing only
    from preflight.core.scan import ScanContext


class ExportError(Exception):
    """A file that isn't an export, or is one we can't read faithfully."""

    def __init__(self, message: str, hint: str | None = None) -> None:
        super().__init__(message)
        self.hint = hint


def read(path: Path) -> Any:
    """The JSON in a file, or a sentence about why there isn't any."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ExportError(f"Couldn't read {path} ({exc.strerror or exc}).") from exc
    except UnicodeDecodeError as exc:
        raise ExportError(
            f"{path.name} isn't a text file.",
            "Pass the .json file a scan writes next to its report.",
        ) from exc
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise ExportError(
            f"{path.name} isn't valid JSON (line {exc.lineno}).",
            "Pass the .json file a scan writes next to its report.",
        ) from exc


def check_schema(data: Any, name: str, *, purpose: str) -> None:
    """Refuse what isn't an export, and what a newer Preflight wrote."""
    if not isinstance(data, dict) or "schema_version" not in data:
        raise ExportError(
            f"{name} isn't a Preflight export.",
            "Pass the .json file a scan writes next to its report.",
        )
    version = data["schema_version"]
    if not isinstance(version, int) or version > SCHEMA_VERSION:
        raise ExportError(
            f"{name} was written by a newer Preflight (schema {version}).",
            f"Upgrade Preflight to {purpose} it.",
        )


def load(path: Path) -> ScanResult:
    """The scan an export was written from."""
    return restore(read(path), path.name)


def restore(data: Any, name: str = "the export") -> ScanResult:
    """`ScanResult.to_dict`, backwards.

    Fields added since schema version 1 was first written are optional, so
    an export from before accepting existed still opens.
    """
    check_schema(data, name, purpose="open")
    if "scan" not in data and "accounts" in data:
        raise ExportError(
            f"{name} is the overview of several accounts, not one account's scan.",
            "Name one of the reports it lists under 'files'.",
        )
    try:
        return _result(data)
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        raise ExportError(
            f"{name} is missing part of a Preflight export ({exc}).",
            "It may have been edited by hand, or cut off while being written.",
        ) from exc


def _result(data: dict[str, Any]) -> ScanResult:
    scan = data["scan"]
    acceptances = data.get("acceptances") or {}
    findings = tuple(_finding(item) for item in data["findings"])
    outcomes = tuple(_outcome(item, findings) for item in data["checks"])

    # Every total is worked out from the outcomes. A finding whose check
    # isn't listed would be printed and never counted.
    known = {outcome.check.key for outcome in outcomes}
    for finding in findings:
        if finding.check not in known:
            raise ValueError(f"{finding.id} came from a check it doesn't list")

    by_id = {finding.id: finding for finding in findings}
    started_at, finished_at = _times(scan)
    return ScanResult(
        account=_account(data["account"]),
        regions=tuple(scan["regions"]),
        outcomes=outcomes,
        modules=tuple(_module(item) for item in data["modules"]),
        started_at=started_at,
        finished_at=finished_at,
        lookback_days=int(scan["lookback_days"]),
        credentials=scan.get("credentials", ""),
        command=data["preflight"].get("command", ""),
        spend=_spend(data["spend"]) if data.get("spend") else None,
        notes=tuple(data.get("notes", ())),
        version=data["preflight"]["version"],
        demo=bool(scan.get("demo", False)),
        redacted=bool(scan.get("redacted", False)),
        prices_reviewed=scan["prices_reviewed"],
        accepted=tuple(
            Accepted(_finding(item), _acceptance(item["accepted"]))
            for item in data.get("accepted", ())
        ),
        # A lapsed entry's finding is counted again, so it's in the list.
        lapsed=tuple(
            Accepted(by_id[item["id"]], _acceptance(item)) for item in acceptances.get("lapsed", ())
        ),
        unused_acceptances=tuple(_acceptance(item) for item in acceptances.get("unused", ())),
        accept_file=acceptances.get("file") or "",
        # Kept in the order the file has them. Figures are exported to the
        # cent, and ranking on those could swap two that were nearly equal.
        _findings=findings,
    )


def _times(scan: dict[str, Any]) -> tuple[datetime, datetime]:
    """When it started and finished, as far apart as the export says it took.

    Both times are exported to the second and the duration to a tenth, so
    the two whole seconds on their own can be most of a second out. This
    picks the pair that agrees with all three - and if none does, the times
    win, because they're what the report's date and file name come from.
    """
    started = datetime.fromisoformat(scan["started_at"])
    finished = datetime.fromisoformat(scan["finished_at"])
    took = float(scan.get("duration_seconds", 0.0))
    # The duration is rounded too, by up to half a tenth either way.
    for seconds in (took, took + 0.049, max(took - 0.049, 0.0)):
        length = timedelta(seconds=seconds)
        end = max(started + length, finished)
        begin = end - length
        if (begin.replace(microsecond=0), end.replace(microsecond=0)) == (started, finished):
            return begin, end
    return started, finished


def _account(item: dict[str, Any]) -> Account:
    return Account(
        id=str(item["id"]),
        arn=item.get("identity_arn", ""),
        kind=item.get("identity_kind", "unknown"),
        is_preflight_role=bool(item.get("is_preflight_role", False)),
        name=item.get("name"),
    )


def _finding(item: dict[str, Any]) -> Finding:
    resource = item["resource"]
    monthly = _monthly(item)
    return Finding(
        check=item["check"],
        module=item["module"],
        title=item["title"],
        resource=Resource(
            id=resource["id"],
            kind=resource["kind"],
            region=resource["region"],
            name=resource.get("name"),
            arn=resource.get("arn"),
            tags=dict(resource.get("tags") or {}),
        ),
        evidence=tuple(item["evidence"]),
        recommendation=item["recommendation"],
        confidence=Confidence(item["confidence"]),
        estimate=(
            Estimate(monthly, item.get("estimate_basis") or "") if monthly is not None else None
        ),
        severity=Severity(item["severity"]),
    )


def _monthly(item: dict[str, Any]) -> float | None:
    """What a finding costs a month, as near to what the check said as we can get.

    Both figures are rounded to the cent, which puts a yearly total built
    from the monthly one out by up to six. A twelfth of the yearly figure is
    closer, as long as it still rounds to the monthly one.
    """
    monthly = item.get("estimated_monthly_savings_usd")
    if monthly is None:
        return None
    annual = item.get("estimated_annual_savings_usd")
    if annual is not None:
        twelfth = annual / 12
        # Half a cent exactly goes either way on the last bit of the float,
        # so its two neighbours are worth a try.
        for exact in (twelfth, math.nextafter(twelfth, 0), math.nextafter(twelfth, math.inf)):
            if round(exact, 2) == monthly:
                return float(exact)
    return float(monthly)


def _outcome(item: dict[str, Any], findings: Iterable[Finding]) -> CheckOutcome:
    return CheckOutcome(
        check=Check(
            key=item["key"],
            title=item["title"],
            looks_for=item["looks_for"],
            actions=tuple(item["actions"]),
            run=_cannot_run,
        ),
        status=item["status"],
        findings=tuple(finding for finding in findings if finding.check == item["key"]),
        reason=item.get("reason"),
        missing_action=item.get("missing_action"),
        examined=int(item.get("resources_examined", 0)),
        seconds=float(item.get("seconds", 0.0)),
        accepted=int(item.get("accepted", 0)),
    )


def _cannot_run(_ctx: ScanContext) -> Iterable[Finding]:
    raise RuntimeError("This check was read from an export. It has no code to run.")


def _module(item: dict[str, Any]) -> Module:
    return Module(key=item["key"], name=item["name"], summary="", iam_actions=())


def _acceptance(item: dict[str, Any]) -> Acceptance:
    until = item.get("until")
    return Acceptance(
        finding=item["finding"],
        reason=item["reason"],
        until=date.fromisoformat(until) if until else None,
        by=item.get("by"),
    )


def _spend(item: dict[str, Any]) -> Spend:
    return Spend(
        period=item["period"],
        total_usd=float(item["total_usd"]),
        currency=item["currency"],
        services=tuple(
            ServiceSpend(service["name"], float(service["amount_usd"]))
            for service in item.get("top_services", ())
        ),
    )
