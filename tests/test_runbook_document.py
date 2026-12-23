"""The runbook somebody reads and runs from, one command at a time."""

from __future__ import annotations

import json
import re
import shlex
from dataclasses import replace

import pytest

from preflight import demo
from preflight.core.findings import Finding, Resource, Severity
from preflight.runbook.document import RunbookError, build, markdown, write


@pytest.fixture(scope="module")
def sample():
    return demo.build()


def with_findings(result, *findings):
    return replace(result, _findings=tuple(findings))


def balancer(name, check="idle-load-balancers", **changes):
    details = {
        "check": check,
        "module": "cost",
        "title": "Classic load balancer with nothing behind it",
        "resource": Resource(id=name, kind="elb:classic", region="us-east-1"),
        "evidence": (),
        "recommendation": "Delete it.",
    }
    return Finding(**{**details, **changes})


def test_every_open_finding_is_in_it_once_worst_first(sample):
    runbook = build(sample)
    here = [entry.finding.id for entry in runbook.entries]
    assert sorted(here + [f.id for f in runbook.by_hand]) == sorted(f.id for f in sample.findings)
    order = [finding.id for finding in sample.findings]
    assert here == sorted(here, key=order.index)
    assert runbook.entries and runbook.by_hand


def test_what_was_accepted_is_left_alone(sample):
    text = markdown(build(sample))
    assert sample.accepted, "or this proves nothing"
    for accepted in sample.accepted:
        assert accepted.finding.id not in [e.finding.id for e in build(sample).entries]
        assert f"-id {accepted.finding.resource.id}" not in text


def test_starts_by_checking_the_account(sample):
    text = markdown(build(sample))
    first = re.search(r"```sh\n(.*?)\n```", text, re.S).group(1)
    assert first == "aws sts get-caller-identity --query Account"
    assert sample.account.id in text[: text.index("```sh")]


def test_says_what_cant_be_undone_before_the_command(sample):
    text = markdown(build(sample, which=["log-groups-kept-forever"]))
    assert text.index("**Can't be undone.**") < text.index("aws logs put-retention-policy")
    assert "**Not all of it**" in text
    assert "**To undo:**" in text


def test_every_command_in_it_is_one_shell_command(sample):
    blocks = re.findall(r"^```sh\n(.*?)\n```$", markdown(build(sample)), re.S | re.M)
    assert len(blocks) > 30
    for block in blocks:
        words = shlex.split(block)
        assert words[0] == "aws"
        assert not {";", "&&", "|", ">", "<"} & set(words)


def test_what_to_fill_in_is_named_beside_the_command(sample):
    assert "Fill in `<smaller-type>`." in markdown(build(sample, which=["oversized-instances"]))


def test_choosing_findings(sample):
    volumes = build(sample, which=["unattached-ebs-volumes"])
    assert {entry.finding.check for entry in volumes.entries} == {"unattached-ebs-volumes"}
    assert build(sample, which=["cost/*"]).entries
    assert all(e.finding.module == "cost" for e in build(sample, which=["COST/*"]).entries)
    high = build(sample, at_least=Severity.HIGH)
    chosen = [*(entry.finding for entry in high.entries), *high.by_hand]
    assert chosen and all(finding.level is Severity.HIGH for finding in chosen)


def test_asking_for_something_that_isnt_there_is_an_error(sample):
    with pytest.raises(RunbookError, match="nonesuch"):
        build(sample, which=["unattached-ebs-volumes", "nonesuch"])


def test_a_redacted_scan_has_no_real_names_to_use(sample):
    with pytest.raises(RunbookError, match="redacted"):
        build(sample.redact())


def test_two_findings_about_one_resource_point_at_each_other(sample):
    one, two = balancer("web"), balancer("web", title="Another thing about it", module="other")
    elsewhere = replace(one, resource=replace(one.resource, region="eu-west-1"))
    trail = replace(one, resource=replace(one.resource, kind="cloudtrail:region", id="web"))
    trail = replace(trail, check="trail-coverage")
    runbook = build(with_findings(sample, one, two, elsewhere, trail))
    assert [runbook.related(entry) for entry in runbook.entries] == [(2,), (1,), (), ()]
    assert "**Same resource as 2.**" in markdown(runbook)


def test_a_hostile_name_cant_leave_its_code_block(sample):
    name = "```\n# owned"
    assert build(with_findings(sample, balancer(name))).by_hand, "a newline has no safe spelling"
    text = markdown(build(with_findings(sample, balancer("x```y"), balancer("<img src=x>"))))
    assert "\n````sh\n" in text
    outside = re.sub(r"^(`{3,})sh\n.*?\n\1$", "", text, flags=re.S | re.M)
    assert "<img" not in re.sub(r"(`+).*?\1", "", outside)


def test_nothing_to_run_is_still_a_document(sample):
    text = markdown(build(with_findings(sample)))
    assert "```" not in text and "What's here" not in text


def test_as_json(sample):
    runbook = build(sample)
    data = json.loads(runbook.to_json())
    assert data["schema_version"] == 1 and data["account"] == sample.account.id
    assert len(data["findings"]) == len(runbook.entries)
    steps = [step for finding in data["findings"] for step in finding["steps"]]
    assert {step["effect"] for step in steps} == {"look", "change", "permanent"}
    assert any(step["fill_in"] for step in steps)


def test_the_file_isnt_taken_for_a_scan(sample, tmp_path):
    from preflight.core.compare import exports_in

    path = write(build(sample), tmp_path / "new")
    assert path.name.startswith("preflight-runbook-") and path.suffix == ".md"
    assert exports_in(tmp_path / "new") == []
