"""The report as a web page, and the page over several accounts.

It keeps the promises the other reports make, and two of its own: nothing a
resource's owner wrote can become markup, and the page can't load anything.
Both are checked on the parsed page rather than on its text.
"""

from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import replace
from datetime import date, timedelta
from html.parser import HTMLParser

import pytest
from conftest import NOW
from test_report import ACCOUNT, finding, outcome, result

from preflight import demo
from preflight.core import markdown, webpage
from preflight.core.accept import Acceptance, Accepted
from preflight.core.findings import Resource
from preflight.core.overview import AccountScan, Overview, Unread
from preflight.core.report import Account
from preflight.core.scan import CheckOutcome
from preflight.modules.cost import COST

VOID = {"meta", "br", "input"}


class Page(HTMLParser):
    """A page as a browser would read it: its tags, its text, its blocks."""

    def __init__(self, source):
        super().__init__()
        self.tags, self.open = [], []
        self.words, self.blocks = [], {"style": "", "script": ""}
        self.feed(source)
        self.close()
        self.text = " ".join("".join(self.words).split())

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))
        if tag not in VOID:
            self.open.append(tag)

    def handle_endtag(self, tag):
        assert self.open and self.open.pop() == tag, f"</{tag}> closes something else"

    def handle_data(self, data):
        if self.open and self.open[-1] in self.blocks:
            self.blocks[self.open[-1]] += data
        else:
            self.words.append(data)

    def all(self, tag):
        return [attrs for name, attrs in self.tags if name == tag]

    @property
    def ids(self):
        return [attrs["id"] for _tag, attrs in self.tags if "id" in attrs]

    @property
    def links(self):
        return [attrs["href"] for attrs in self.all("a")]

    @property
    def policy(self):
        (content,) = (
            attrs["content"]
            for attrs in self.all("meta")
            if attrs.get("http-equiv") == "Content-Security-Policy"
        )
        return dict(part.split(" ", 1) for part in content.split("; "))


def page(report):
    parsed = Page(webpage.build(report))
    assert parsed.open == [], "everything opened is closed"
    return parsed


@pytest.fixture(scope="module")
def sample():
    return replace(demo.build(now=NOW), started_at=NOW, finished_at=NOW)


def test_it_leads_with_the_number_and_the_fix():
    text = page(result([outcome([finding(monthly=123.0)])])).text
    assert "Preflight report: account 123456789012" in text
    assert "$123 a month" in text
    assert text.index("Start here") < text.index("Delete it.")


def test_every_finding_is_written_with_its_evidence_and_arithmetic():
    parsed = page(result([outcome([finding(), finding(resource_id="vol-b")])]))
    assert len(parsed.all("details")) == 2
    for words in (
        "vol-0aaa1111bbbb2222a is attached to nothing.",
        "vol-b is attached to nothing.",
        "500 GB at $0.08/GB-month",
        "owner: platform",
        "ID: cost/unattached-ebs-volumes/us-east-1/vol-b",
    ):
        assert words in parsed.text


def test_an_unpriced_finding_has_no_dollar_figure():
    parsed = page(result([outcome([finding(monthly=None)])]))
    assert "None of them is a question of money" in parsed.text
    assert "a month" not in parsed.text
    assert "low severity: old-data" in parsed.text
    assert parsed.all("details")[0]["data-cost"] == "0.00"


def test_a_scan_with_nothing_found_has_nothing_to_search():
    parsed = page(result([outcome([], examined=12)]))
    assert "Nothing worth flagging" in parsed.text
    assert "12 resources checked" in parsed.text
    assert "Start here" not in parsed.text
    assert parsed.all("form") == parsed.all("script") == []
    assert parsed.policy["script-src"] == "'none'"


def test_it_admits_to_what_it_could_not_read():
    skipped = CheckOutcome(
        COST.checks[1],
        "skipped",
        (),
        reason="the role can't call ec2:DescribeImages",
        missing_action="ec2:DescribeImages",
    )
    text = page(result([outcome([finding()]), skipped])).text
    assert "What this scan couldn't see" in text
    assert "the role can't call ec2:DescribeImages" in text
    assert "Missing: ec2:DescribeImages." in text


def test_accepted_lapsed_and_unused_entries_are_all_listed():
    entry = Acceptance("cost/*", "Rollback point", until=date(2027, 3, 1), by="maya")
    report = replace(
        result([outcome([finding()])]),
        accepted=(Accepted(finding(resource_id="vol-kept"), entry),),
        lapsed=(Accepted(finding(), replace(entry, until=date(2026, 1, 2))),),
        unused_acceptances=(Acceptance("cost/gone", "Long fixed"),),
        accept_file="./preflight.toml",
    )
    text = page(report).text
    assert "Accepted: Rollback point (until 1 March 2027, by maya)" in text
    assert "Unattached volume vol-0aaa1111bbbb2222a, accepted until 2 January 2026" in text
    assert "cost/gone: Long fixed" in text


def test_a_redacted_page_says_so_and_names_nothing():
    source = webpage.build(result([outcome([finding()])]).redact())
    assert "Redacted." in source
    assert "123456789012" not in source
    assert "vol-0aaa1111bbbb2222a" not in source


def test_the_whole_demo_renders_every_section(sample):
    parsed = page(sample)
    for heading in (
        "Start here",
        "Everything we found",
        "Accepted",
        "What was checked",
        "How these numbers were worked out",
    ):
        assert heading in parsed.text
    assert "Sample data." in parsed.text
    assert len(parsed.all("details")) == len(sample.findings)
    assert webpage.build(sample) == webpage.build(sample)


def test_the_numbers_are_the_markdowns(sample):
    source = webpage.build(sample)
    titles = re.findall(
        r'<span class="number dim">(\d+)</span>.*?<span class="title">(.*?)</span>', source
    )
    written = markdown.build(sample)
    assert len(titles) == len(sample.findings)
    for (number, title), (_, _check, item) in zip(titles, webpage._numbered(sample), strict=True):
        assert title == webpage.esc(item.title)
        assert f"#### {number}. {markdown.text(item.title)}" in written


def test_every_link_within_the_page_has_somewhere_to_go(sample):
    parsed = page(sample)
    inside = [link[1:] for link in parsed.links if link.startswith("#")]
    assert len(inside) == len(sample.headline)
    assert set(inside) <= set(parsed.ids)
    assert len(parsed.ids) == len(set(parsed.ids))


def test_the_filters_offer_only_what_was_found():
    report = result([outcome([finding(monthly=200.0), finding(region="eu-west-1", monthly=1.0)])])
    offered = [attrs["value"] for attrs in page(report).all("option")]
    assert offered == [
        *("", "high", "low"),
        *("", "cost"),
        *("", "eu-west-1", "us-east-1"),
        *("report", "saving", "severity"),
    ]


def test_it_writes_next_to_the_json(tmp_path):
    report = result([outcome([finding()])])
    path = webpage.write(report, tmp_path / "out")
    assert path.name == f"{report.filename_stem()}.html"
    assert path.read_text(encoding="utf-8") == webpage.build(report)


# --- what it may load ---------------------------------------------------


def test_the_policy_allows_the_blocks_on_the_page_and_nothing_else(sample):
    parsed = page(sample)

    def hashed(text):
        return f"'sha256-{base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()}'"

    assert parsed.policy == {
        "default-src": "'none'",
        "style-src": hashed(parsed.blocks["style"]),
        "script-src": hashed(parsed.blocks["script"]),
        "base-uri": "'none'",
        "form-action": "'none'",
    }


def test_it_fetches_nothing_and_links_only_home(sample):
    parsed = page(sample)
    assert not {"img", "link", "iframe"} & {tag for tag, _attrs in parsed.tags}
    for _tag, attrs in parsed.tags:
        assert not {"src", "style"} & attrs.keys()
    away = [link for link in parsed.links if not link.startswith("#")]
    assert all(link.startswith("https://jetonecloud.com") for link in away)


# --- other people's words -----------------------------------------------

HOSTILE = (
    "<script>alert(1)</script>",
    '"><img src=x onerror=alert(1)>',
    "' onmouseover='alert(1)",
    "</summary></details></style>",
    "&amp; &lt;b&gt;",
)


@pytest.mark.parametrize("words", HOSTILE)
def test_nothing_in_a_scan_can_become_markup(words):
    def report(text):
        item = replace(
            finding(),
            title=text,
            resource=Resource(
                id=text, kind="ec2:volume", region=text, name=text, tags={"Owner": text}
            ),
            evidence=(text,),
            recommendation=text,
        )
        entry = Acceptance(text, text, by=text)
        return replace(
            result([outcome([item])]),
            account=replace(ACCOUNT, name=text),
            regions=(text,),
            notes=(text,),
            command=text,
            accepted=(Accepted(item, entry),),
            unused_acceptances=(entry,),
            accept_file=text,
        )

    parsed, plain = page(report(words)), page(report("plain"))
    assert [(tag, sorted(attrs)) for tag, attrs in parsed.tags] == [
        (tag, sorted(attrs)) for tag, attrs in plain.tags
    ]
    assert parsed.text.count(words) == plain.text.count("plain")
    assert parsed.all("details")[0]["data-region"] == words


# --- several accounts ---------------------------------------------------


def scanned(name, number, *findings):
    account = Account(id=str(number) * 12, arn="arn:aws:iam::x:role/y", name=name)
    return AccountScan(name, result([outcome(findings)], account=account))


def over(*scans, unread=(), **kwargs):
    return Overview(tuple(scans), tuple(unread), NOW - timedelta(seconds=30), NOW, **kwargs)


def test_the_overview_links_to_the_pages_beside_it(tmp_path):
    scans = []
    for scan in (scanned("production", 1, finding()), scanned("staging", 2, finding())):
        path = webpage.write(scan.result, tmp_path)
        scans.append(replace(scan, files=(str(path), str(path.with_suffix(".json")))))
    path = webpage.write_overview(over(*scans), tmp_path)
    assert path.name == f"preflight-accounts-{NOW:%Y%m%d-%H%M%S}.html"
    parsed = Page(path.read_text(encoding="utf-8"))
    beside = {link for link in parsed.links if link.startswith("./")}
    assert len(beside) == 2
    assert all((tmp_path / link).is_file() for link in beside)
    assert "$80.00 a month" in parsed.text or "$80 a month" in parsed.text
    assert "In more than one account" in parsed.text


def test_an_account_with_no_page_is_named_and_not_linked():
    parsed = Page(webpage.build_overview(over(scanned("production", 1, finding()))))
    assert "production (111111111111)" in parsed.text
    assert not [link for link in parsed.links if link.startswith("./")]


def test_an_account_that_was_not_read_is_said_before_the_totals_are_used():
    missing = Unread("sandbox", "Not allowed to assume the role.", "Check the trust policy.")
    text = Page(webpage.build_overview(over(scanned("dev", 3), unread=[missing]))).text
    assert "sandbox: Not allowed to assume the role. Check the trust policy." in text
    assert text.index("Not read") < text.index("The accounts")


def test_a_redacted_overview_names_no_account():
    scan = scanned("production", 1, finding()).redact(1)
    missing = Unread("sandbox", "role/sandbox-reader said no").redact(2)
    source = webpage.build_overview(over(scan, unread=[missing], redacted=True))
    for secret in ("production", "111111111111", "sandbox", "vol-0aaa1111bbbb2222a"):
        assert secret not in source
    assert "account-1" in source
    assert "account-2" in source


@pytest.mark.parametrize("words", HOSTILE)
def test_an_account_name_cannot_become_markup(words):
    def tags(name):
        scan = scanned(name, 1, finding())
        scans = (replace(scan, files=(f"{name}.html",)), scanned(f"{name}2", 2, finding()))
        source = webpage.build_overview(over(*scans, unread=[Unread(name, name, name)]))
        return [(tag, sorted(attrs)) for tag, attrs in Page(source).tags]

    assert tags(words) == tags("plain")
