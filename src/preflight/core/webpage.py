"""The report, as a web page.

The terminal report scrolls away, the PDF is fixed and the Markdown is for a
ticket. This is the one to work through: a single HTML file that opens in any
browser, from disk, with nothing installed and nothing running.

One file on purpose. The styles are in it, no font or image is fetched, and
the page carries a content security policy that lets it load nothing at all,
so opening a report can't tell anyone it was opened. The only links that leave
it are the ones to Jet1 at the foot.

As in the Markdown report, most of the words in it were written by somebody
else: resource names, tag values, a health check's failure reason. Every value
off a `ScanResult` goes through `esc` or `code` before it's written, and the
policy is the second lock: markup that got through still couldn't run.

Findings keep the numbers they have in the PDF and the Markdown, so "number
12" is the same finding whichever copy somebody is holding.
"""

from __future__ import annotations

import base64
import hashlib
import html
from collections.abc import Iterable
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import quote

from preflight.core import brand
from preflight.core.naming import OVERVIEW_STEM

if TYPE_CHECKING:  # pragma: no cover - typing only
    from preflight.core.findings import Finding
    from preflight.core.overview import AccountScan, Overview
    from preflight.core.report import ScanResult

#: Every colour is paired with a word wherever it's used. The severity ones
#: are dark enough on light, and light enough on dark, to read as text.
STYLE = """
:root {
  color-scheme: light dark;
  --paper: #fff; --panel: #f5f7f8; --ink: #1b2226; --dim: #58636a; --line: #d5dcdf;
  --accent: #0f5c70; --high: #b3261e; --medium: #8a5a00; --low: #2b6478;
}
@media (prefers-color-scheme: dark) {
  :root {
    --paper: #14191c; --panel: #1d2428; --ink: #e5eaec; --dim: #a0adb3; --line: #364046;
    --accent: #6cc3d8; --high: #ff9a90; --medium: #f0bd5b; --low: #8fc9dc;
  }
}
* { box-sizing: border-box; }
[hidden] { display: none !important; }
body {
  margin: 0 auto; max-width: 62rem; padding: 2rem 1.25rem 4rem;
  background: var(--paper); color: var(--ink);
  font: 1rem/1.55 system-ui, sans-serif; overflow-wrap: anywhere;
}
h1 { font-size: 1.5rem; line-height: 1.25; margin: 0 0 .5rem; }
h2 { font-size: 1.2rem; margin: 2.75rem 0 .5rem; }
p { margin: .5rem 0; }
a { color: var(--accent); }
code, pre { font-family: ui-monospace, monospace; font-size: .9em; }
pre { background: var(--panel); padding: .75rem 1rem; white-space: pre-wrap; }
.dim { color: var(--dim); }
.note { background: var(--panel); padding: .75rem 1rem; }
.saving { font-size: 1.75rem; font-weight: 650; line-height: 1.25; margin: 1.5rem 0 .25rem; }
.high, .medium, .low { font-weight: 600; }
.high { color: var(--high); }
.medium { color: var(--medium); }
.low { color: var(--low); }
.scroll { overflow-x: auto; }
table { border-collapse: collapse; width: 100%; font-size: .92rem; }
th, td {
  border-bottom: 1px solid var(--line); padding: .45rem .9rem .45rem 0;
  text-align: left; vertical-align: top; overflow-wrap: normal;
}
th { color: var(--dim); font-weight: 600; }
.number { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
li { margin: .35rem 0; }
.start li { margin: .9rem 0; }
.finding { border-bottom: 1px solid var(--line); }
.finding summary {
  display: grid; grid-template-columns: 2.25rem 4.5rem minmax(0, 1fr) auto;
  gap: 0 .75rem; align-items: baseline; padding: .7rem 0; cursor: pointer; list-style: none;
}
.finding summary::-webkit-details-marker { display: none; }
.finding summary:hover .title { text-decoration: underline; }
.finding .title { font-weight: 600; }
.finding .where { grid-column: 3 / -1; color: var(--dim); font-size: .9rem; }
.finding .body { padding: 0 0 1rem 3rem; scroll-margin-top: 6rem; }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
.controls {
  position: sticky; top: 0; z-index: 1; display: flex; flex-wrap: wrap; gap: .6rem 1rem;
  align-items: end; padding: .75rem 0; background: var(--paper);
  border-bottom: 1px solid var(--line);
}
.controls label { color: var(--dim); font-size: .85rem; }
.controls input, .controls select, .controls button {
  display: block; font: inherit; font-size: .95rem; color: var(--ink);
  background: var(--panel); border: 1px solid var(--line); padding: .35rem .5rem;
}
.controls .search { flex: 1 1 14rem; }
.controls .search input { width: 100%; }
.controls output { flex-basis: 100%; color: var(--dim); font-size: .9rem; }
footer { border-top: 1px solid var(--line); margin-top: 3rem; color: var(--dim); }
@media (max-width: 40rem) {
  .controls { position: static; }
  .finding summary { grid-template-columns: 2rem minmax(0, 1fr) auto; }
  .finding .title { grid-column: 1 / -1; grid-row: 2; }
  .finding .where { grid-column: 1 / -1; }
  .finding .body { padding-left: 0; }
}
@media print {
  body { max-width: none; padding: 0; }
  .controls { display: none; }
  .finding summary { break-after: avoid; }
  .finding::details-content { content-visibility: visible; display: block; }
}
"""


#: Filtering and sorting, over what's already on the page. It adds no text of
#: its own but the count, and that through `textContent`, so nothing in a
#: report is ever parsed a second time. Without it the page is the whole
#: report in its usual order, and the controls stay hidden.
SCRIPT = """
"use strict";
(() => {
  const list = document.getElementById("findings");
  const form = document.getElementById("controls");
  if (!list || !form) return;
  const { search, severity, module, region, sort, toggle, shown } = form.elements;
  const ranks = { high: 0, medium: 1, low: 2 };
  const items = Array.from(list.children, (node, order) => ({
    node, order,
    severity: node.dataset.severity,
    module: node.dataset.module,
    region: node.dataset.region,
    cost: Number(node.dataset.cost || 0),
    text: node.textContent.toLowerCase(),
  }));
  const orders = {
    report: () => 0,
    saving: (a, b) => b.cost - a.cost,
    severity: (a, b) => ranks[a.severity] - ranks[b.severity] || b.cost - a.cost,
  };
  const dollars = new Intl.NumberFormat("en-US", {
    style: "currency", currency: "USD", maximumFractionDigits: 0,
  });
  const visible = () => items.filter((item) => !item.node.hidden);

  const label = () => {
    const open = visible();
    const all = open.length > 0 && open.every((item) => item.node.open);
    toggle.textContent = all ? "Close all" : "Open all";
  };
  const filter = () => {
    const words = search.value.toLowerCase().split(/\\s+/).filter(Boolean);
    for (const item of items) {
      item.node.hidden = !(
        (!severity.value || item.severity === severity.value) &&
        (!module.value || item.module === module.value) &&
        (!region.value || item.region === region.value) &&
        words.every((word) => item.text.includes(word))
      );
    }
    const left = visible();
    const cost = left.reduce((total, item) => total + item.cost, 0);
    shown.value = `Showing ${left.length} of ${items.length}` +
      (cost ? `, ${dollars.format(cost)} a month` : "");
    label();
  };
  const arrange = () => {
    const by = orders[sort.value] || orders.report;
    list.append(...[...items].sort((a, b) => by(a, b) || a.order - b.order)
      .map((item) => item.node));
  };
  // A link to a finding has to work whatever the filters are hiding.
  const follow = () => {
    const target = document.getElementById(location.hash.slice(1));
    const item = target && items.find(({ node }) => node.contains(target));
    if (!item) return;
    if (item.node.hidden) {
      form.reset();
      filter();
      arrange();
    }
    item.node.open = true;
    item.node.scrollIntoView();
  };

  form.addEventListener("submit", (event) => event.preventDefault());
  form.addEventListener("input", filter);
  sort.addEventListener("change", arrange);
  toggle.addEventListener("click", () => {
    const open = toggle.textContent === "Open all";
    for (const item of visible()) item.node.open = open;
    label();
  });
  list.addEventListener("toggle", label, true);
  window.addEventListener("hashchange", follow);
  // The same link twice doesn't change the hash, and has to work twice.
  document.addEventListener("click", (event) => {
    const link = event.target.closest('a[href^="#finding-"]');
    if (link && link.hash === location.hash) follow();
  });

  // Paper can't be clicked: print what's showing in full, then put it back.
  let closed = [];
  window.addEventListener("beforeprint", () => {
    closed = visible().filter((item) => !item.node.open);
    for (const item of closed) item.node.open = true;
  });
  window.addEventListener("afterprint", () => {
    for (const item of closed) item.node.open = false;
    closed = [];
  });

  // Whatever is scrolled to, by a link or the keyboard, stops below the
  // controls while they're stuck to the top rather than behind them.
  const clear = () => {
    const stuck = getComputedStyle(form).position === "sticky";
    document.documentElement.style.scrollPaddingTop = stuck ? `${form.offsetHeight}px` : "";
  };
  window.addEventListener("resize", clear);

  form.hidden = false;
  // A browser can restore the controls' old values when a page is reloaded.
  filter();
  arrange();
  clear();
  follow();
})();
"""


def esc(value: Any) -> str:
    """Somebody else's words, as text: safe between tags and in a quoted attribute."""
    return html.escape(str(value), quote=True)


def code(value: Any) -> str:
    """An identifier, set as one."""
    return f"<code>{esc(value)}</code>"


def _resource(resource: Any) -> str:
    """A resource as the report names it: its Name tag if it has one, and its ID."""
    if resource.name:
        return f"{esc(resource.name)} ({code(resource.id)})"
    return code(resource.id)


def _severity(level: Any) -> str:
    return f'<span class="{esc(level.label)}">{esc(level.label)}</span>'


def _table(headers: list[str], rows: Iterable[list[str]], align: str) -> str:
    """A table of cells already escaped. `align` has one of `l`, `r` per column."""
    marks = [' class="number"' if mark == "r" else "" for mark in align]
    head = "".join(
        f'<th scope="col"{mark}>{esc(header)}</th>'
        for header, mark in zip(headers, marks, strict=True)
    )
    body = "\n".join(
        "<tr>"
        + "".join(f"<td{mark}>{cell or '-'}</td>" for cell, mark in zip(row, marks, strict=True))
        + "</tr>"
        for row in rows
    )
    return (
        f'<div class="scroll"><table>\n<thead><tr>{head}</tr></thead>\n'
        f"<tbody>\n{body}\n</tbody>\n</table></div>"
    )


def _hash(text: str) -> str:
    """What a content security policy calls an inline block it allows."""
    digest = hashlib.sha256(text.encode("utf-8")).digest()
    return f"'sha256-{base64.b64encode(digest).decode('ascii')}'"


def _page(title: str, sections: Iterable[str], *, script: str = "") -> str:
    """A whole document around `sections`, allowed to load nothing.

    The styles and the script are allowed by their hashes rather than by
    `unsafe-inline`, so the policy permits the blocks written here and no
    others: a script that got into the page some other way wouldn't run.
    """
    allowed = _hash(script) if script else "'none'"
    policy = "; ".join(
        (
            "default-src 'none'",
            f"style-src {_hash(STYLE)}",
            f"script-src {allowed}",
            "base-uri 'none'",
            "form-action 'none'",
        )
    )
    tail = f"\n<script>{script}</script>" if script else ""
    body = "\n\n".join(section for section in sections if section)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{policy}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta name="robots" content="noindex">
<title>{esc(title)}</title>
<style>{STYLE}</style>
</head>
<body>
{body}{tail}
</body>
</html>
"""


# --- one account ------------------------------------------------------------


def build(result: ScanResult) -> str:
    """The whole report as one HTML document."""
    return _page(
        f"Preflight report: {result.account.label}",
        (
            _top(result),
            _start_here(result),
            _findings(result),
            _accepted(result),
            _checked(result),
            _gaps(result),
            _method(result),
            _colophon(result.version),
        ),
        script=SCRIPT if result.findings else "",
    )


def write(result: ScanResult, directory: Any) -> Path:
    """Write the page into `directory`, returning where it went."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{result.filename_stem()}.html"
    path.write_text(build(result), encoding="utf-8")
    return path


def _numbered(result: ScanResult) -> list[tuple[int, Any, Finding]]:
    """Number, check and finding, counted the way the PDF and the Markdown count."""
    rows: list[tuple[int, Any, Finding]] = []
    for group in result.groups():
        for finding in group["findings"]:
            rows.append((len(rows) + 1, group["check"], finding))
    return rows


def _counts(by_severity: dict[str, int]) -> str:
    """`3 high, 9 medium, 4 low`, each in its colour."""
    return ", ".join(
        f'<span class="{level}">{by_severity[level]} {level}</span>'
        for level in ("high", "medium", "low")
    )


def _top(result: ScanResult) -> str:
    """The title, the particulars, the number, and the counts."""
    from preflight.core.report import accepted_sentence, money, percent, plural

    when = result.finished_at.strftime("%d %B %Y at %H:%M UTC")
    regions = (
        ", ".join(esc(region) for region in result.regions)
        if len(result.regions) <= 6
        else f"{len(result.regions)} regions"
    )
    lines = [
        "<header>",
        f"<h1>Preflight report: account {esc(result.account.label)}</h1>",
        f'<p class="dim">Scanned {when} with Preflight {esc(result.version)}. {regions}. '
        f"Usage over {result.lookback_days} days.</p>",
    ]
    if result.demo:
        lines.append(
            '<p class="note"><strong>Sample data.</strong> This report came from a made-up '
            "account so you can see the shape of one. Nothing here was read from AWS.</p>"
        )
    if result.redacted:
        lines.append(
            '<p class="note"><strong>Redacted.</strong> Account and resource identifiers have '
            "been replaced with stable pseudonyms. The same resource keeps the same label "
            "throughout, and the arithmetic is unchanged.</p>"
        )

    count = len(result.findings)
    regions_read = f"{len(result.regions)} {plural(len(result.regions), 'region')}"
    if result.findings and not result.priced:
        lines += [
            f'<p class="saving">{count} {plural(count, "finding")} worth a look</p>',
            "<p>None of them is a question of money, so no saving is estimated.</p>",
        ]
    elif result.findings:
        share = ""
        if result.share_of_spend is not None:
            share = f", or {percent(result.share_of_spend)} of last month's bill"
        lines += [
            f'<p class="saving">{esc(money(result.monthly_usd))} a month</p>',
            f"<p>Estimated saving. {esc(money(result.annual_usd))} a year{esc(share)}.</p>",
        ]
    else:
        lines += [
            '<p class="saving">Nothing worth flagging</p>',
            f"<p>{result.examined} resources checked across {regions_read}.</p>",
        ]
    lines.append(
        f"<p>{count} {plural(count, 'finding')}: {_counts(result.by_severity)}. "
        f"{len(result.ran)} of {len(result.outcomes)} checks ran, over "
        f"{result.examined} {plural(result.examined, 'resource')}.</p>"
    )
    accepted = accepted_sentence(result)
    if accepted:
        lines.append(f'<p class="dim">{esc(accepted)}</p>')
    lines.append("</header>")
    return "\n".join(lines)


def _start_here(result: ScanResult) -> str:
    from preflight.core.report import per_month

    if not result.headline:
        return ""
    numbers = {finding.id: number for number, _check, finding in _numbered(result)}
    items = []
    for finding in result.headline:
        marker = per_month(finding.monthly_usd) or f"{finding.level.label} severity"
        items.append(
            f'<li><a href="#finding-{numbers[finding.id]}"><strong>{esc(finding.title)}</strong>'
            f"</a><br>\n{esc(marker)}: {_resource(finding.resource)}, "
            f"{esc(finding.resource.region)}<br>\n{esc(finding.recommendation)}</li>"
        )
    return "\n".join(
        (
            "<section>",
            "<h2>Start here</h2>",
            f"<p>The {len(items)} worth doing first, by what they save.</p>",
            '<ol class="start">',
            *items,
            "</ol>",
            "</section>",
        )
    )


def _findings(result: ScanResult) -> str:
    """Every finding, closed to one line each until it's opened."""
    numbered = _numbered(result)
    if not numbered:
        return ""
    return "\n".join(
        (
            "<section>",
            "<h2>Everything we found</h2>",
            "<p>Open one for its evidence, its arithmetic and what to do. "
            "The numbers match the PDF and the Markdown.</p>",
            _controls(result, [finding for _number, _check, finding in numbered]),
            '<div id="findings">',
            *(_finding(number, check, finding) for number, check, finding in numbered),
            "</div>",
            "</section>",
        )
    )


def _select(name: str, label: str, options: Iterable[tuple[str, str]]) -> str:
    choices = "".join(
        f'<option value="{esc(value)}">{esc(text)}</option>' for value, text in options
    )
    return f'<label>{esc(label)}<select name="{name}">{choices}</select></label>'


def _controls(result: ScanResult, findings: list[Finding]) -> str:
    """What to show and in what order. Hidden until the script is there to act on it.

    Only what the findings have is offered, so no choice comes up empty.
    """
    levels = {finding.level.label for finding in findings}
    names = {module.key: module.name for module in result.modules}
    modules = dict.fromkeys(finding.module for finding in findings)
    regions = sorted({finding.resource.region for finding in findings})
    return "\n".join(
        (
            '<form id="controls" class="controls" autocomplete="off" hidden>',
            '<label class="search">Search'
            '<input type="search" name="search" placeholder="a name, an ID, an owner"></label>',
            _select(
                "severity",
                "Severity",
                [("", "All"), *((key, key) for key in ("high", "medium", "low") if key in levels)],
            ),
            _select(
                "module", "Module", [("", "All"), *((key, names.get(key, key)) for key in modules)]
            ),
            _select("region", "Region", [("", "All"), *((key, key) for key in regions)]),
            _select(
                "sort",
                "Order",
                [("report", "As numbered"), ("saving", "Saving"), ("severity", "Severity")],
            ),
            '<button type="button" name="toggle">Open all</button>',
            '<output name="shown"></output>',
            "</form>",
        )
    )


def _finding(number: int, check: Any, finding: Finding) -> str:
    """One finding: what it is, what it costs, the evidence, and what to do.

    The anchor is on the body rather than the `<details>` around it: a browser
    following a link opens whatever the target is inside of, not the target.
    """
    from preflight.core.report import per_month

    resource = finding.resource
    where = [_resource(resource), esc(resource.region)]
    if resource.owner:
        where.append(f"owner: {esc(resource.owner)}")
    lines = [
        f'<details class="finding" data-severity="{esc(finding.level.label)}" '
        f'data-module="{esc(finding.module)}" data-region="{esc(resource.region)}" '
        f'data-cost="{finding.monthly_usd or 0:.2f}">',
        f'<summary><span class="number dim">{number}</span> {_severity(finding.level)} '
        f'<span class="title">{esc(finding.title)}</span> '
        f'<span class="number">{esc(per_month(finding.monthly_usd) or "")}</span> '
        f'<span class="where">{", ".join(where)}</span></summary>',
        f'<div class="body" id="finding-{number}">',
        "<ul>",
        *(f"<li>{esc(line)}</li>" for line in finding.evidence),
        "</ul>",
        f"<p><strong>What to do:</strong> {esc(finding.recommendation)}</p>",
    ]
    if finding.estimate:
        lines.append(
            f'<p class="dim">How the number was worked out: {esc(finding.estimate.basis)}</p>'
        )
    lines += [
        f'<p class="dim">{esc(check.title)}. {esc(finding.confidence.label)} confidence. '
        f"ID: {code(finding.id)}</p>",
        "</div>",
        "</details>",
    ]
    return "\n".join(lines)


def _accepted(result: ScanResult) -> str:
    from preflight.core.accept import day
    from preflight.core.report import per_month

    if not (result.accepted or result.lapsed or result.unused_acceptances):
        return ""
    where = code(result.accept_file) if result.accept_file else "the accept file"
    lines = [
        "<section>",
        "<h2>Accepted</h2>",
        f"<p>Found, and left out of the totals: {where} says each has been decided about.</p>",
    ]
    if result.accepted:
        lines.append("<ul>")
        for item in result.accepted:
            finding, entry = item.finding, item.acceptance
            cost = per_month(finding.monthly_usd)
            reason = f"{entry.reason} ({entry.terms})" if entry.terms else entry.reason
            lines.append(
                f"<li><strong>{esc(finding.title)}</strong>{f', {esc(cost)}' if cost else ''}<br>\n"
                f"{_severity(finding.level)} severity, {_resource(finding.resource)}, "
                f"{esc(finding.resource.region)}<br>\nAccepted: {esc(reason)}</li>"
            )
        lines.append("</ul>")
    if result.lapsed:
        lines += ["<p>Accepted once, and counted again now the date has passed:</p>", "<ul>"]
        for item in result.lapsed:
            until = day(item.acceptance.until) if item.acceptance.until else "its date"
            lines.append(f"<li>{esc(item.finding.title)}, accepted until {esc(until)}</li>")
        lines.append("</ul>")
    if result.unused_acceptances:
        lines += [
            f"<p>In {where}, but not found by this scan. Fixed, or the ID is mistyped:</p>",
            "<ul>",
            *(
                f"<li>{code(entry.finding)}: {esc(entry.reason)}</li>"
                for entry in result.unused_acceptances
            ),
            "</ul>",
        ]
    lines.append("</section>")
    return "\n".join(lines)


def _status(outcome: Any) -> str:
    if outcome.clean:
        return "clear"
    if outcome.ran and not outcome.findings:
        return f"{outcome.accepted} accepted"
    if outcome.ran:
        return f"{len(outcome.findings)} to look at"
    return "skipped" if outcome.status == "skipped" else "failed"


def _checked(result: ScanResult) -> str:
    from preflight.core.report import UNKNOWN

    if not result.outcomes:
        return ""
    table = _table(
        ["Check", "What it looks for", "Looked at", "Status"],
        (
            [
                esc(outcome.check.title),
                esc(outcome.check.looks_for),
                str(outcome.examined) if outcome.status != "skipped" else UNKNOWN,
                _status(outcome),
            ]
            for outcome in result.outcomes
        ),
        "llrl",
    )
    return (
        "<section>\n<h2>What was checked</h2>\n"
        "<p>Including the checks that found nothing, which is the good news.</p>\n"
        f"{table}\n</section>"
    )


def _gaps(result: ScanResult) -> str:
    if not (result.skipped or result.failed or result.notes):
        return ""
    lines = [
        "<section>",
        "<h2>What this scan couldn't see</h2>",
        "<p>So you can judge how complete the rest of it is.</p>",
        "<ul>",
    ]
    for word, outcomes in (("Skipped", result.skipped), ("Failed", result.failed)):
        lines += [
            f"<li><strong>{word}</strong> {esc(outcome.check.title)}: {esc(outcome.reason)}</li>"
            for outcome in outcomes
        ]
    lines += [f"<li><strong>Note</strong> {esc(note)}</li>" for note in result.notes]
    lines.append("</ul>")
    if result.missing_actions:
        missing = ", ".join(code(action) for action in result.missing_actions)
        lines += [
            f"<p>Missing: {missing}. Regenerate a role with everything the checks need:</p>",
            "<pre>preflight scan --modules cost --save</pre>",
        ]
    lines.append("</section>")
    return "\n".join(lines)


def _method(result: ScanResult) -> str:
    """The arithmetic, stated rather than implied, as on paper."""
    from preflight.core.paper import method_notes

    lines = [
        "<section>",
        "<h2>How these numbers were worked out</h2>",
        "<ol>",
        *(f"<li>{esc(note)}</li>" for note in method_notes(result)),
        "</ol>",
    ]
    if result.command:
        lines += ["<p>Reproduce this scan:</p>", f"<pre>{esc(result.command)}</pre>"]
    lines.append("</section>")
    return "\n".join(lines)


def _colophon(version: str) -> str:
    return "\n".join(
        (
            "<footer>",
            f"<p>Made by Preflight {esc(version)}, powered by "
            f'<a href="https://{esc(brand.SITE)}">{esc(brand.NAME)}</a>. {esc(brand.WHAT)}</p>',
            f'<p>Want a hand fixing these? <a href="{esc(brand.BOOK)}">Book a call</a>.</p>',
            "</footer>",
        )
    )


# --- several accounts -------------------------------------------------------


def build_overview(overview: Overview) -> str:
    """The page in front of several accounts' reports, linked to each."""
    return _page(
        "Preflight: accounts overview",
        (
            _overview_top(overview),
            _unread(overview),
            _overview_start(overview),
            _accounts(overview),
            _shared(overview),
            _colophon(overview.version),
        ),
    )


def write_overview(overview: Overview, directory: Any) -> Path:
    """Write the overview page next to the reports it links to."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    when = overview.finished_at.strftime("%Y%m%d-%H%M%S")
    path = directory / f"{OVERVIEW_STEM}-{when}.html"
    path.write_text(build_overview(overview), encoding="utf-8")
    return path


def _account(scan: AccountScan) -> str:
    """An account's name, linked to its page if it has one.

    By file name alone: every page of one run is in one directory, and the
    links have to survive that directory being moved or zipped. The `./`
    keeps a name from being read as anything but a file.
    """
    page = next((Path(file).name for file in scan.files if file.endswith(".html")), None)
    if page is None:
        return esc(scan.name)
    return f'<a href="./{esc(quote(page))}">{esc(scan.name)}</a>'


def _overview_top(overview: Overview) -> str:
    from preflight.core.report import money, plural

    when = overview.finished_at.strftime("%d %B %Y at %H:%M UTC")
    read, count = len(overview.scans), len(overview.findings)
    lines = [
        "<header>",
        f"<h1>Preflight: {read} {plural(read, 'account')}</h1>",
        f'<p class="dim">Scanned {when} with Preflight {esc(overview.version)}.</p>',
    ]
    if overview.redacted:
        lines.append(
            '<p class="note"><strong>Redacted.</strong> Accounts and resources have been '
            "replaced with pseudonyms. Each account's are its own: vol-1 in one isn't vol-1 "
            "in another.</p>"
        )
    if overview.priced:
        lines += [
            f'<p class="saving">{esc(money(overview.monthly_usd))} a month</p>',
            f"<p>Estimated saving across them. {esc(money(overview.annual_usd))} a year.</p>",
        ]
    elif count:
        lines.append(f'<p class="saving">{count} {plural(count, "finding")} worth a look</p>')
    else:
        lines.append('<p class="saving">Nothing worth flagging</p>')
    lines.append(f"<p>{count} {plural(count, 'finding')}: {_counts(overview.by_severity)}.</p>")
    if overview.accepted:
        were = "was" if overview.accepted == 1 else "were"
        lines.append(f'<p class="dim">{overview.accepted} more {were} accepted, not counted.</p>')
    lines.append("</header>")
    return "\n".join(lines)


def _unread(overview: Overview) -> str:
    """Before anything that adds up, since every total leaves these out."""
    if not overview.unread:
        return ""
    return "\n".join(
        (
            "<section>",
            "<h2>Not read</h2>",
            "<p>Missing from every figure on this page.</p>",
            "<ul>",
            *(
                f"<li><strong>{esc(entry.name)}</strong>: {esc(entry.reason)}"
                f"{f' {esc(entry.hint)}' if entry.hint else ''}</li>"
                for entry in overview.unread
            ),
            "</ul>",
            "</section>",
        )
    )


def _overview_start(overview: Overview) -> str:
    from preflight.core.report import per_month

    if not overview.headline:
        return ""
    accounts = {scan.name: _account(scan) for scan in overview.scans}
    items = []
    for placed in overview.headline:
        finding = placed.finding
        marker = per_month(finding.monthly_usd) or f"{finding.level.label} severity"
        items.append(
            f"<li><strong>{esc(finding.title)}</strong><br>\n"
            f"{esc(marker)}, in {accounts[placed.account]}: {_resource(finding.resource)}, "
            f"{esc(finding.resource.region)}<br>\n{esc(finding.recommendation)}</li>"
        )
    return "\n".join(
        (
            "<section>",
            "<h2>Start here</h2>",
            f"<p>The {len(items)} worth doing first in any of them, by what they save.</p>",
            '<ol class="start">',
            *items,
            "</ol>",
            "</section>",
        )
    )


def _accounts(overview: Overview) -> str:
    from preflight.core.report import money

    rows = []
    for scan in overview.ranked():
        result, counts = scan.result, scan.result.by_severity
        name = _account(scan)
        # Redacted, the ID is the name.
        rows.append(
            [
                name if result.account.id == scan.name else f"{name} ({code(result.account.id)})",
                *(str(counts[level]) for level in ("high", "medium", "low")),
                esc(money(result.monthly_usd)) if result.priced else "",
                str(scan.incomplete) if scan.incomplete else "",
            ]
        )
    table = _table(["Account", "High", "Medium", "Low", "$/month", "Not checked"], rows, "lrrrrr")
    return (
        "<section>\n<h2>The accounts</h2>\n"
        "<p>In the order to open them: most high-severity findings first, then the most "
        f"money.</p>\n{table}\n</section>"
    )


def _shared(overview: Overview) -> str:
    from preflight.core.report import money

    shared = overview.shared()
    if not shared:
        return ""
    table = _table(
        ["Check", "Accounts", "Findings", "$/month"],
        (
            [
                esc(item.check.title),
                ", ".join(esc(name) for name in item.accounts),
                str(len(item.findings)),
                esc(money(item.monthly_usd)) if item.monthly_usd is not None else "",
            ]
            for item in shared
        ),
        "llrr",
    )
    return (
        "<section>\n<h2>In more than one account</h2>\n"
        "<p>These often have one cause, a template or a module, and are one fix there.</p>\n"
        f"{table}\n</section>"
    )
