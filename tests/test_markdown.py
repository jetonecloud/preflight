"""The report as Markdown, for an issue, a pull request or a ticket.

It makes the same promises the terminal and the PDF do - the number, what to
do first, every finding with its evidence and arithmetic, what the scan
couldn't see - and one more of its own: nothing a resource's owner wrote can
change what the page renders as, or notify anybody when it's pasted.
"""

from __future__ import annotations

import re
from dataclasses import replace

import pytest
from conftest import NOW
from test_report import finding, outcome, result

from preflight import demo
from preflight.core import markdown
from preflight.core.findings import Resource
from preflight.core.scan import CheckOutcome
from preflight.modules.cost import COST


def test_it_leads_with_the_number_and_the_fix():
    text = markdown.build(result([outcome([finding(monthly=123.0)])]))
    assert text.startswith("# Preflight report: account `123456789012`\n")
    assert r"**Estimated saving: \$123 a month**" in text
    assert "## Start here" in text
    assert "Delete it." in text


def test_every_finding_is_written_with_its_evidence_and_arithmetic():
    report = result([outcome([finding(), finding(resource_id="vol-0bbb2222cccc3333b")])])
    text = markdown.build(report)
    assert "`vol-0aaa1111bbbb2222a`" in text
    assert "`vol-0bbb2222cccc3333b`" in text
    assert "- vol-0aaa1111bbbb2222a is attached to nothing." in text
    assert "**What to do:** Delete it." in text
    assert r"500 GB at \$0.08/GB-month" in text
    assert "ID: `cost/unattached-ebs-volumes/us-east-1/vol-0aaa1111bbbb2222a`" in text


def test_the_index_and_the_detail_number_the_findings_the_same_way():
    report = result([outcome([finding(monthly=90.0), finding(resource_id="vol-b", monthly=10.0)])])
    text = markdown.build(report)
    assert "| 1 | `unattached-ebs-volumes` | old-data (`vol-0aaa1111bbbb2222a`)" in text
    assert "| 2 | `unattached-ebs-volumes` | old-data (`vol-b`)" in text
    assert text.index("#### 1. ") < text.index("#### 2. ")


def test_an_unpriced_finding_has_no_dollar_figure():
    text = markdown.build(result([outcome([finding(monthly=None)])]))
    assert "None of them is a question of money" in text
    assert "Estimated saving" not in text
    assert "| low | - |" in text
    assert "low severity: old-data" in text


def test_a_scan_with_nothing_found_says_so():
    text = markdown.build(result([outcome([], examined=12)]))
    assert "**Nothing worth flagging.** 12 resources checked" in text
    assert "## Start here" not in text
    assert "## Everything we found" not in text
    assert "**clear**" in text


def test_it_admits_to_what_it_could_not_read():
    skipped = CheckOutcome(
        COST.checks[1],
        "skipped",
        (),
        reason="the role can't call ec2:DescribeImages",
        missing_action="ec2:DescribeImages",
    )
    text = markdown.build(result([outcome([finding()]), skipped]))
    assert "## What this scan couldn't see" in text
    assert "can't call ec2:DescribeImages" in text
    assert "Missing: `ec2:DescribeImages`" in text
    assert "preflight scan --modules cost --save" in text


def test_the_method_and_the_command_are_on_every_report():
    text = markdown.build(result([outcome([finding()])]))
    assert "## How these numbers were worked out" in text
    assert "```sh\npreflight scan --modules cost\n```" in text


def test_a_redacted_report_says_so_and_names_nothing():
    report = result([outcome([finding()])]).redact()
    text = markdown.build(report)
    assert "> **Redacted.**" in text
    assert "123456789012" not in text
    assert "vol-0aaa1111bbbb2222a" not in text


def test_the_whole_demo_renders_every_section():
    sample = replace(demo.build(now=NOW), started_at=NOW, finished_at=NOW)
    text = markdown.build(sample)
    for heading in (
        "## Start here",
        "## Everything we found",
        "## The findings in full",
        "## Accepted",
        "## What was checked",
        "## How these numbers were worked out",
    ):
        assert f"\n{heading}\n" in text
    assert "> **Sample data.**" in text
    assert text.count("\n#### ") == len(sample.findings)
    assert text == markdown.build(sample), "the same scan always gives the same text"


def test_it_writes_next_to_the_json(tmp_path):
    report = result([outcome([finding()])])
    path = markdown.write(report, tmp_path / "out")
    assert path.name == f"{report.filename_stem()}.md"
    assert path.read_text(encoding="utf-8") == markdown.build(report)


# --- other people's words -----------------------------------------------


def hostile(name, evidence="ok"):
    """A finding about a resource whose name and evidence somebody else wrote."""
    plain = finding()
    return replace(
        plain,
        title=name,
        resource=Resource(id="vol-1", kind="ec2:volume", region="us-east-1", name=name),
        evidence=(evidence,),
    )


@pytest.mark.parametrize(
    "name, kept_out",
    [
        ("[click](https://evil.example)", "[click](https"),
        ("![x](https://evil.example/x.png)", "![x]("),
        ("<img src=x onerror=alert(1)>", "<img"),
        ("**loud** _shout_", "**loud**"),
        ("a | b | c", "a | b"),
        ("`tick` me", "`tick` me"),
        ("$x^2$ maths", "$x^2$"),
    ],
)
def test_a_name_cannot_turn_into_markup(name, kept_out):
    text = markdown.build(result([outcome([hostile(name)])]))
    assert not re.search(r"(?<!\\)" + re.escape(kept_out), text)


def test_a_name_cannot_mention_anyone_or_link_an_issue():
    text = markdown.build(result([outcome([hostile("ping @octocat and @org/team about #42")])]))
    assert "`@octocat`" in text
    assert "`@org/team`" in text
    assert "`#42`" in text
    assert " @octocat" not in text


def test_an_email_address_is_not_a_mention():
    assert markdown.text("owner maya@example.com") == "owner maya@example.com"


def test_a_line_break_cannot_end_a_list_item_or_a_table_row():
    text = markdown.build(result([outcome([hostile("two\nlines", evidence="one\n# heading")])]))
    assert "two lines" in text
    assert "- one # heading" in text
    assert "\n# heading" not in text


@pytest.mark.parametrize(
    "raw, escaped",
    [
        ("- not a list", r"\- not a list"),
        ("+ nor this", r"\+ nor this"),
        ("# not a heading", r"\# not a heading"),
        ("1. not numbered", r"1\. not numbered"),
        ("0.2.0 is a version", "0.2.0 is a version"),
        ("-5 degrees", "-5 degrees"),
    ],
)
def test_what_starts_a_line_cannot_start_a_block(raw, escaped):
    assert markdown.text(raw) == escaped


@pytest.mark.parametrize(
    "raw, span",
    [
        ("vol-1", "`vol-1`"),
        ("a`b", "``a`b``"),
        ("`edge", "`` `edge ``"),
        ("a|b", "`a&#124;b`"),
    ],
)
def test_a_code_span_holds_whatever_it_is_given(raw, span):
    assert markdown.code(raw) == span
