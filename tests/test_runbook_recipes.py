"""What each recipe tells somebody to run, held to AWS's own description of the calls.

A wrong command here is run by a person with permission to delete things, so
every one is checked against botocore's model: the operation exists, and has
those parameters, of those types, with none missing.
"""

from __future__ import annotations

import shlex
from functools import cache

import boto3
import pytest
from botocore.validate import ParamValidator

from preflight import demo
from preflight.core.findings import Finding, Resource
from preflight.runbook.commands import Command
from preflight.runbook.recipes import RECIPES, recipe_for
from preflight.runbook.steps import Effect

ACCOUNT = "123456789012"


def finding(check, kind, identifier, title="Something", *, arn=None, name=None, advice="Fix it."):
    region = "global" if kind.startswith("iam:") else "us-east-1"
    return Finding(
        check=check,
        module="any",
        title=title,
        resource=Resource(id=identifier, kind=kind, region=region, arn=arn, name=name),
        evidence=(),
        recommendation=advice,
    )


ALB = f"arn:aws:elasticloadbalancing:us-east-1:{ACCOUNT}:loadbalancer/app/web/50dc6c495c0c9188"

#: One of everything there's a recipe for, by a name for the test's ID.
CASES = {
    "volume": finding("unattached-ebs-volumes", "ec2:volume", "vol-0a1b2c3d4e5f60001"),
    "address": finding("unassociated-public-ips", "ec2:elastic-ip", "eipalloc-0123456789abcdef0"),
    "nat": finding("idle-nat-gateways", "ec2:nat-gateway", "nat-0123456789abcdef0"),
    "alb": finding("idle-load-balancers", "elb:application", "web", arn=ALB),
    "classic": finding("idle-load-balancers", "elb:classic", "legacy"),
    "stopped-instance": finding("long-stopped-instances", "ec2:instance", "i-0dd1ce4455667701"),
    "stopped-database": finding("stopped-databases", "rds:instance", "old", "Stopped mysql"),
    "snapshot": finding("old-snapshots", "ec2:snapshot", "snap-0123456789abcdef0"),
    "database-snapshot": finding("old-database-snapshots", "rds:snapshot", "before-v2"),
    "oversized": finding("oversized-instances", "ec2:instance", "i-0b5a9c1d2e3f40001"),
}

#: Findings those checks make that no command would settle.
BY_HAND = {
    "ec2-classic-address": finding("unassociated-public-ips", "ec2:elastic-ip", "203.0.113.17"),
    "stopped-aurora": finding("stopped-databases", "rds:instance", "a", "Stopped aurora-mysql"),
}


@cache
def client(service):
    session = boto3.session.Session("AKIAEXAMPLE", "secret", region_name="us-east-1")
    return session.client(service)


def check_against_the_api(command: Command) -> None:
    api = client({"s3api": "s3"}.get(command.service, command.service))
    if command.wait:
        assert command.operation in api.waiter_names, command
        waiter = api._get_waiter_config()["waiters"]
        name = next(key for key in waiter if _snake(key) == command.operation)
        operation = waiter[name]["operation"]
    else:
        operation = command.operation
    shape = api.meta.service_model.operation_model(operation).input_shape
    if shape is None:
        assert not command.params, command
        return
    report = ParamValidator().validate(dict(command.params), shape)
    assert not report.has_errors(), f"{command}\n{report.generate_report()}"


def _snake(name):
    from botocore import xform_name

    return xform_name(name)


@pytest.mark.parametrize("case", CASES.values(), ids=CASES)
def test_every_command_is_one_aws_would_accept(case):
    recipe = recipe_for(case)
    assert recipe is not None
    for step in recipe.steps:
        check_against_the_api(step.command)


@pytest.mark.parametrize("case", CASES.values(), ids=CASES)
def test_every_recipe_is_told_properly(case):
    recipe = recipe_for(case)
    assert any(step.effect is not Effect.LOOK for step in recipe.steps), "or it's no recipe"
    assert recipe.undo
    for step in recipe.steps:
        assert case.resource.id not in step.why, "names belong in the command, where they're quoted"
        assert step.why[0].isupper() and step.why.endswith(".")
        if case.resource.region != "global":
            assert step.command.region, f"{step.command.operation} would use the default region"


@pytest.mark.parametrize("case", BY_HAND.values(), ids=BY_HAND)
def test_what_a_command_wouldnt_settle_has_none(case):
    assert recipe_for(case) is None


def test_every_recipe_has_a_case_and_is_for_a_real_check():
    from preflight.modules import REGISTRY

    assert set(RECIPES) == {case.check for case in CASES.values()}
    assert set(RECIPES) <= {check.key for module in REGISTRY for check in module.checks}


def test_every_command_for_the_sample_account_is_valid():
    """Real findings, written by the checks, so a reworded title can't lose a recipe."""
    for found in demo.build().findings:
        recipe = recipe_for(found)
        for step in recipe.steps if recipe else ():
            check_against_the_api(step.command)


def test_nothing_is_deleted_before_it_has_been_looked_at():
    for name, case in CASES.items():
        steps = recipe_for(case).steps
        if any(step.effect is Effect.PERMANENT for step in steps):
            assert steps[0].effect is not Effect.PERMANENT, name


def test_a_copy_is_made_before_the_original_goes():
    for name, copy, gone in (
        ("volume", "CreateSnapshot", "DeleteVolume"),
        ("stopped-instance", "CreateImage", "TerminateInstances"),
    ):
        operations = [step.command.operation for step in recipe_for(CASES[name]).steps]
        assert operations.index(copy) < operations.index(gone)
    (delete,) = [
        s
        for s in recipe_for(CASES["stopped-database"]).steps
        if s.command.params.get("FinalDBSnapshotIdentifier")
    ]
    assert "--no-skip-final-snapshot" in str(delete.command)


def test_a_hostile_name_stays_a_name_or_gets_no_commands():
    name = "x; rm -rf ~ $(id)"
    recipe = recipe_for(finding("idle-load-balancers", "elb:classic", name))
    for step in recipe.steps:
        assert name in shlex.split(str(step.command))
    assert recipe_for(finding("idle-load-balancers", "elb:classic", "file:///etc/passwd")) is None
