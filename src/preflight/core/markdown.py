"""The report, as Markdown.

The terminal report is for the person who ran the scan and the PDF is for
the person they send it to. This one is for where the work gets tracked: the
body of a GitHub issue, a pull request, a wiki page, a ticket. The same
`ScanResult`, the same sections in the same order, the same arithmetic under
every number - written as GitHub-flavoured Markdown, which those places all
render and which still reads as plain text where they don't.

Most of what's in a report was written by somebody else: resource names, tag
values, a health check's failure reason. Pasted into an issue, any of that
could turn into a link, a heading, an image, a table that swallows the rest
of the page, or a notification to someone with a matching username. So
everything that comes off a `ScanResult` is escaped before it's written, and
identifiers go into code spans, where nothing is ever interpreted.

Like the PDF, it fetches nothing and links out to nothing of the account's.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING, Any

from preflight.core import brand

if TYPE_CHECKING:  # pragma: no cover - typing only
    from preflight.core.report import ScanResult

#: What can change the meaning of text in the middle of a line: emphasis,
#: code, links and images, HTML and entities, table cells, strikethrough, and
#: GitHub's `$` maths. Escaped with a backslash, which CommonMark allows before
#: any ASCII punctuation. The rest - full stops, slashes, colons - is left as
#: it is, so the file still reads as plain text.
_INLINE = re.compile(r"([\\`*_\[\]<>|!~&$])")

#: What starts a heading or a list at the start of a line: `#`, `-`, `+` or
#: `1.` with a space after it. A version number like 0.2.0 doesn't.
_MARKER = re.compile(r"(#+|[+-])(?=\s|$)")
_NUMBERED = re.compile(r"(\d+)([.)])(?=\s|$)")

#: What GitHub turns into a notification or a link to an issue: `@someone`,
#: `@org/team`, `#123`. A backslash doesn't stop either, since both are found
#: in the rendered text; a code span does. An email address isn't a mention.
_REFERENCE = re.compile(r"(?<![\w`])(@[\w-]+(?:/[\w.-]+)?|#\d+)\b")


def text(value: Any) -> str:
    """Somebody else's words, made to mean only themselves.

    Escapes what Markdown would act on, puts mentions and issue references in
    code spans, and folds the text onto one line, since a line break inside a
    list item or a table cell ends it.
    """
    flat = " ".join(str(value).split())
    parts = _REFERENCE.split(flat)
    out = []
    for index, part in enumerate(parts):
        if index % 2:
            out.append(code(part))
        else:
            out.append(_INLINE.sub(r"\\\1", part))
    escaped = "".join(out)
    return _escape_leading(escaped)


def _escape_leading(line: str) -> str:
    """`\\#`, `\\-`, `\\+`, or `1\\.`: a digit can't be escaped, its full stop can."""
    if _MARKER.match(line):
        return "\\" + line
    numbered = _NUMBERED.match(line)
    if numbered:
        return f"{numbered.group(1)}\\{line[numbered.end(1) :]}"
    return line


def code(value: Any) -> str:
    """An identifier, in a code span long enough to hold whatever it contains.

    Nothing inside a code span is interpreted, mentions and links included.
    The fence is one backtick longer than the longest run inside, and padded
    when the value starts or ends with one, which is the CommonMark rule.
    """
    flat = " ".join(str(value).split())
    if not flat:
        return ""
    longest = max((len(run) for run in re.findall(r"`+", flat)), default=0)
    fence = "`" * (longest + 1)
    if flat.startswith("`") or flat.endswith("`"):
        flat = f" {flat} "
    # A pipe ends a table cell even inside a code span on GitHub.
    return f"{fence}{flat.replace('|', '&#124;')}{fence}"


def _cell(value: str) -> str:
    """A table cell's contents, already escaped, with nothing left to break the row."""
    return value or "-"


def _table(headers: list[str], rows: list[list[str]], align: str) -> list[str]:
    """A pipe table. `align` has one of `l`, `r` per column."""
    rule = {"l": ":---", "r": "---:"}
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join(rule[mark] for mark in align) + " |",
    ]
    lines.extend("| " + " | ".join(_cell(cell) for cell in row) + " |" for row in rows)
    return lines


def _resource(resource: Any) -> str:
    """A resource as the report names it: its Name tag if it has one, and its ID."""
    if resource.name:
        return f"{text(resource.name)} ({code(resource.id)})"
    return code(resource.id)


# --- the document -----------------------------------------------------------


def build(result: ScanResult) -> str:
    """The whole report as one Markdown document."""
    sections = (
        _top(result),
        _start_here(result),
        _index(result),
        _detail(result),
        _accepted(result),
        _checked(result),
        _gaps(result),
        _method(result),
        _colophon(result),
    )
    return "\n\n".join("\n".join(lines) for lines in sections if lines) + "\n"


def write(result: ScanResult, directory: Any) -> Path:
    """Write the Markdown into `directory`, returning where it went."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{result.filename_stem()}.md"
    path.write_text(build(result), encoding="utf-8")
    return path


def _top(result: ScanResult) -> list[str]:
    """The title, the particulars, the number, and the counts."""
    from preflight.core.report import accepted_sentence, money, percent, plural

    when = result.finished_at.strftime("%d %B %Y at %H:%M UTC")
    regions = (
        ", ".join(code(region) for region in result.regions)
        if len(result.regions) <= 6
        else f"{len(result.regions)} regions"
    )
    lines = [
        f"# Preflight report: account {code(result.account.label)}",
        "",
        f"**Scanned** {when} with Preflight {text(result.version)}  ",
        f"**Regions** {regions}  ",
        f"**Usage window** {result.lookback_days} days",
    ]
    if result.demo:
        lines += [
            "",
            "> **Sample data.** This report came from a made-up account so you can see "
            "the shape of one. Nothing here was read from AWS.",
        ]
    if result.redacted:
        lines += [
            "",
            "> **Redacted.** Account and resource identifiers have been replaced with "
            "stable pseudonyms. The same resource keeps the same label throughout, and "
            "the arithmetic is unchanged.",
        ]

    lines.append("")
    if result.findings and not result.priced:
        count = len(result.findings)
        lines.append(
            f"**{count} {plural(count, 'finding')} worth a look.** None of them is a "
            "question of money, so no saving is estimated."
        )
    elif result.findings:
        share = ""
        if result.share_of_spend is not None:
            share = f", or {percent(result.share_of_spend)} of last month's bill"
        lines.append(
            f"**Estimated saving: {text(money(result.monthly_usd))} a month**, "
            f"{text(money(result.annual_usd))} a year{text(share)}."
        )
    else:
        lines.append(
            f"**Nothing worth flagging.** {result.examined} resources checked across "
            f"{len(result.regions)} {plural(len(result.regions), 'region')}."
        )

    counts = result.by_severity
    lines += [
        "",
        *_table(
            ["Findings", "High", "Medium", "Low", "Checks run", "Resources"],
            [
                [
                    str(len(result.findings)),
                    str(counts["high"]),
                    str(counts["medium"]),
                    str(counts["low"]),
                    f"{len(result.ran)} of {len(result.outcomes)}",
                    str(result.examined),
                ]
            ],
            "rrrrrr",
        ),
    ]
    accepted = accepted_sentence(result)
    if accepted:
        lines += ["", f"_{text(accepted)}_"]
    return lines


def _start_here(result: ScanResult) -> list[str]:
    from preflight.core.report import per_month

    if not result.headline:
        return []
    lines = [
        "## Start here",
        "",
        f"The {len(result.headline)} worth doing first, by what they save.",
        "",
    ]
    for index, finding in enumerate(result.headline, start=1):
        marker = per_month(finding.monthly_usd) or f"{finding.level.label} severity"
        lines += [
            f"{index}. **{text(finding.title)}**  ",
            f"   {text(marker)}: {_resource(finding.resource)}, {code(finding.resource.region)}  ",
            f"   {text(finding.recommendation)}",
        ]
    return lines


def _numbered(result: ScanResult) -> list[tuple[int, Any]]:
    """Findings numbered once, in reading order, so index and detail agree."""
    rows: list[tuple[int, Any]] = []
    for group in result.groups():
        for finding in group["findings"]:
            rows.append((len(rows) + 1, finding))
    return rows


def _index(result: ScanResult) -> list[str]:
    from preflight.core.report import money

    numbered = _numbered(result)
    if not numbered:
        return []
    return [
        "## Everything we found",
        "",
        f"{len(result.findings)} findings. The numbers match the section that follows.",
        "",
        *_table(
            ["#", "Check", "Resource", "Region", "Severity", r"\$/month"],
            [
                [
                    str(number),
                    code(finding.check),
                    _resource(finding.resource),
                    code(finding.resource.region),
                    finding.level.label,
                    text(money(finding.monthly_usd)) if finding.estimate else "",
                ]
                for number, finding in numbered
            ],
            "rllllr",
        ),
    ]


def _detail(result: ScanResult) -> list[str]:
    """Each check's findings in full, with the evidence and the arithmetic."""
    from preflight.core.report import per_month, plural

    groups = result.groups()
    if not groups:
        return []
    lines = [
        "## The findings in full",
        "",
        "Grouped by the check that found them, with the evidence and the arithmetic for each.",
    ]
    number = 0
    for group in groups:
        count = len(group["findings"])
        parts = [f"{count} {plural(count, 'finding')}"]
        if group["priced"]:
            parts.append(str(per_month(group["monthly_usd"])))
        parts.append(f"looked at {group['outcome'].examined}")
        lines += [
            "",
            f"### {text(group['check'].title)}",
            "",
            f"{text(' - '.join(parts))}. {text(group['check'].looks_for)}",
        ]
        for finding in group["findings"]:
            number += 1
            lines += ["", *_finding(number, finding)]
    return lines


def _finding(number: int, finding: Any) -> list[str]:
    """One finding: what it is, what it costs, the evidence, and what to do."""
    from preflight.core.report import per_month

    resource = finding.resource
    cost = per_month(finding.monthly_usd)
    title = f"{text(finding.title)} - {text(cost)}" if cost else text(finding.title)
    meta = [
        f"{finding.level.label} severity",
        f"{finding.confidence.label} confidence",
        _resource(resource),
        code(resource.region),
    ]
    if resource.owner:
        meta.append(f"owner: {text(resource.owner)}")
    lines = [
        f"#### {number}. {title}",
        "",
        f"_{' - '.join(meta)}_  ",
        f"ID: {code(finding.id)}",
        "",
    ]
    lines += [f"- {text(line)}" for line in finding.evidence]
    lines += ["", f"**What to do:** {text(finding.recommendation)}"]
    if finding.estimate:
        lines += ["", f"_How the number was worked out: {text(finding.estimate.basis)}_"]
    return lines


def _accepted(result: ScanResult) -> list[str]:
    from preflight.core.accept import day
    from preflight.core.report import per_month

    if not (result.accepted or result.lapsed or result.unused_acceptances):
        return []
    where = code(result.accept_file) if result.accept_file else "the accept file"
    lines = [
        "## Accepted",
        "",
        f"Found, and left out of the totals: {where} says each has been decided about.",
    ]
    if result.accepted:
        lines.append("")
    for item in result.accepted:
        finding, entry = item.finding, item.acceptance
        cost = per_month(finding.monthly_usd)
        title = f"{text(finding.title)} - {text(cost)}" if cost else text(finding.title)
        reason = f"{entry.reason} ({entry.terms})" if entry.terms else entry.reason
        lines += [
            f"- **{title}**  ",
            f"  _{finding.level.label} severity - {_resource(finding.resource)} - "
            f"{code(finding.resource.region)}_  ",
            f"  Accepted: {text(reason)}",
        ]
    if result.lapsed:
        lines += ["", "Accepted once, and counted again now the date has passed:", ""]
        for item in result.lapsed:
            until = day(item.acceptance.until) if item.acceptance.until else "its date"
            lines.append(f"- {text(item.finding.title)} - accepted until {text(until)}")
    if result.unused_acceptances:
        lines += [
            "",
            f"In {where}, but not found by this scan - fixed, or the ID is mistyped:",
            "",
        ]
        lines += [
            f"- {code(entry.finding)} - {text(entry.reason)}" for entry in result.unused_acceptances
        ]
    return lines


def _status(outcome: Any) -> str:
    if outcome.clean:
        return "clear"
    if outcome.ran and not outcome.findings:
        return f"{outcome.accepted} accepted"
    if outcome.ran:
        return f"{len(outcome.findings)} to look at"
    return "skipped" if outcome.status == "skipped" else "failed"


def _checked(result: ScanResult) -> list[str]:
    from preflight.core.report import UNKNOWN

    if not result.outcomes:
        return []
    return [
        "## What was checked",
        "",
        "Including the checks that found nothing, which is the good news.",
        "",
        *_table(
            ["Check", "What it looks for", "Looked at", "Found", "Status"],
            [
                [
                    text(outcome.check.title),
                    text(outcome.check.looks_for),
                    str(outcome.examined) if outcome.status != "skipped" else UNKNOWN,
                    str(len(outcome.findings)) if outcome.ran else UNKNOWN,
                    f"**{_status(outcome)}**",
                ]
                for outcome in result.outcomes
            ],
            "llrrl",
        ),
    ]


def _gaps(result: ScanResult) -> list[str]:
    if not (result.skipped or result.failed or result.notes):
        return []
    lines = [
        "## What this scan couldn't see",
        "",
        "So you can judge how complete the rest of it is.",
        "",
    ]
    lines += [
        f"- **Skipped** {text(outcome.check.title)}: {text(outcome.reason)}"
        for outcome in result.skipped
    ]
    lines += [
        f"- **Failed** {text(outcome.check.title)}: {text(outcome.reason)}"
        for outcome in result.failed
    ]
    lines += [f"- **Note** {text(note)}" for note in result.notes]
    if result.missing_actions:
        missing = ", ".join(code(action) for action in result.missing_actions)
        lines += [
            "",
            f"Missing: {missing}. Regenerate a role with everything the checks need:",
            "",
            "```sh",
            "preflight scan --modules cost --save",
            "```",
        ]
    return lines


def _method(result: ScanResult) -> list[str]:
    """The arithmetic, stated rather than implied, as on paper."""
    from preflight.core.paper import method_notes

    lines = [
        "## How these numbers were worked out",
        "",
        *(f"{number}. {text(note)}" for number, note in enumerate(method_notes(result), 1)),
    ]
    if result.command:
        # A fenced block holds anything but a line of three backticks, and
        # the command is one line.
        lines += ["", "Reproduce this scan:", "", "```sh", result.command, "```"]
    return lines


def _colophon(result: ScanResult) -> list[str]:
    return [
        "---",
        "",
        f"_Made by Preflight {text(result.version)}, powered by {brand.NAME}. "
        f"{text(brand.WHAT)} {brand.SITE}_",
    ]
