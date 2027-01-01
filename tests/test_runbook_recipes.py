"""What each recipe tells somebody to run, held to AWS's own description of the calls.

A wrong command here is run by a person with permission to delete things, so
every one is checked against botocore's model: the operation exists, and has
those parameters, of those types, with none missing.
"""

from __future__ import annotations

import re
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

RDS = f"arn:aws:rds:us-east-1:{ACCOUNT}"
TOPIC = f"arn:aws:sns:us-east-1:{ACCOUNT}:ops"
TRAIL = f"arn:aws:cloudtrail:us-east-1:{ACCOUNT}:trail/audit"

#: One of everything there's a recipe for, by a name for the test's ID.
CASES = {
    "volume": finding("unattached-ebs-volumes", "ec2:volume", "vol-0a1b2c3d4e5f60001"),
    "address": finding("unassociated-public-ips", "ec2:elastic-ip", "eipalloc-0123456789abcdef0"),
    "gp2": finding("gp2-volumes", "ec2:ebs-volumes", "us-east-1"),
    "nat": finding("idle-nat-gateways", "ec2:nat-gateway", "nat-0123456789abcdef0"),
    "alb": finding("idle-load-balancers", "elb:application", "web", arn=ALB),
    "classic": finding("idle-load-balancers", "elb:classic", "legacy"),
    "stopped-instance": finding("long-stopped-instances", "ec2:instance", "i-0dd1ce4455667701"),
    "stopped-database": finding("stopped-databases", "rds:instance", "old", "Stopped mysql"),
    "idle-database": finding("idle-databases", "rds:instance", "rehearsal"),
    "snapshot": finding("old-snapshots", "ec2:snapshot", "snap-0123456789abcdef0"),
    "database-snapshot": finding("old-database-snapshots", "rds:snapshot", "before-v2"),
    "oversized": finding("oversized-instances", "ec2:instance", "i-0b5a9c1d2e3f40001"),
    "silent-topic": finding("alarms-that-notify-nobody", "sns:topic", "ops", arn=TOPIC),
    "muted-alarm": finding(
        "alarms-that-notify-nobody",
        "cloudwatch:alarm",
        "p99",
        "Alarm with its actions switched off",
    ),
    "unwatched": finding("unwatched-resources", "rds:db", "app"),
    "logs": finding("log-groups-kept-forever", "logs:log-group", "/aws/lambda/x"),
    "bucket": finding("public-buckets", "s3:bucket", "app-exports"),
    "public-disk": finding("public-snapshots", "ec2:snapshot", "snap-0123456789abcdef3"),
    "public-image": finding("public-snapshots", "ec2:image", "ami-0123456789abcdef0"),
    "public-db-snapshot": finding("public-database-snapshots", "rds:snapshot", "audit"),
    "public-cluster-snapshot": finding("public-database-snapshots", "rds:cluster-snapshot", "x"),
    "public-database": finding("public-databases", "rds:db", "app"),
    "open-group": finding("open-security-groups", "ec2:security-group", "sg-0db0deb000000db01"),
    "unused-password": finding(
        "console-users-without-mfa", "iam:user", "jo", "Unused console password, no MFA"
    ),
    "unused-key": finding("stale-access-keys", "iam:access-key", "AKIAEXAMPLEEXAMPLE00", name="ci"),
    "old-key": finding(
        "stale-access-keys",
        "iam:access-key",
        "AKIAEXAMPLEEXAMPLE00",
        "Access key not rotated in 400 days",
        name="ci",
    ),
    "default-encryption": finding("unencrypted-storage", "ec2:ebs-volumes", "us-east-1"),
    "stopped-trail": finding("trail-coverage", "cloudtrail:trail", "audit", arn=TRAIL),
    "uncovered-region": finding("trail-coverage", "cloudtrail:region", "us-east-1"),
    "no-backups": finding("databases-without-backups", "rds:db", "app"),
    "no-standby": finding("single-az-databases", "rds:db", "app"),
    "one-task": finding(
        "ecs-services-at-risk", "ecs:service", "main/api", advice="Run at least two tasks."
    ),
    "group": finding(
        "autoscaling-groups-that-cant-heal",
        "autoscaling:group",
        "api",
        advice="Resume the suspended processes; set the health check type to ELB, with a grace "
        "period. Then a failed instance is replaced.",
    ),
    "stuck-stack": finding(
        "cloudformation-stacks-at-risk",
        "cloudformation:stack",
        "data",
        advice="Continue the rollback (skipping the resources that block it), then redeploy.",
    ),
    "old-database": finding("databases-past-support", "rds:db", "app", arn=f"{RDS}:db:app"),
    "old-aurora": finding(
        "databases-past-support", "rds:cluster", "orders", arn=f"{RDS}:cluster:orders"
    ),
    "old-kubernetes": finding("kubernetes-past-support", "eks:cluster", "main"),
    "old-function": finding("functions-on-retired-runtimes", "lambda:function", "mailer"),
}

#: Findings those checks make that no command would settle.
BY_HAND = {
    "ec2-classic-address": finding("unassociated-public-ips", "ec2:elastic-ip", "203.0.113.17"),
    "stopped-aurora": finding("stopped-databases", "rds:instance", "a", "Stopped aurora-mysql"),
    "missing-topic": finding(
        "alarms-that-notify-nobody",
        "sns:topic",
        "gone",
        "Alarms sent to a topic that doesn't exist",
        arn=TOPIC,
    ),
    "alarm-with-no-actions": finding(
        "alarms-that-notify-nobody", "cloudwatch:alarm", "p99", "Alarm that notifies nobody"
    ),
    "unwatched-balancer": finding("unwatched-resources", "elb:application", "web", arn=ALB),
    "someone-without-mfa": finding(
        "console-users-without-mfa", "iam:user", "sam", "Console user without MFA"
    ),
    "unencrypted-database": finding("unencrypted-storage", "rds:db", "app"),
    "no-trail": finding("trail-coverage", "cloudtrail:account", ACCOUNT),
    "root": finding("root-user-unguarded", "iam:root-user", "root"),
    "cluster-of-one": finding("single-az-databases", "rds:cluster", "orders"),
    "service-that-wont-start": finding(
        "ecs-services-at-risk", "ecs:service", "main/api", advice="Look at the service's events."
    ),
    "group-in-one-zone": finding(
        "autoscaling-groups-that-cant-heal",
        "autoscaling:group",
        "api",
        advice="Add subnets in at least one more Availability Zone.",
    ),
    "drifted-stack": finding(
        "cloudformation-stacks-at-risk",
        "cloudformation:stack",
        "network",
        advice="Fold the changes into the template.",
    ),
}


#: Parameters the CLI had to rename, back to what the API calls them.
RENAMED = {"kubernetes-version": "version", "notification-endpoint": "Endpoint"}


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
    params = dict(command.params)
    params |= {RENAMED[name]: value for name, value in command.extra.items() if name in RENAMED}
    report = ParamValidator().validate(params, shape)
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
        named = re.search(rf"\b{re.escape(case.resource.id)}\b", step.why)
        assert not named, "names belong in the command, where they're quoted"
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
    for name in ("stopped-database", "idle-database"):
        (delete,) = [
            s
            for s in recipe_for(CASES[name]).steps
            if s.command.params.get("FinalDBSnapshotIdentifier")
        ]
        assert "--no-skip-final-snapshot" in str(delete.command)


def test_a_big_gp2_volume_is_asked_to_stay_as_fast():
    small, big = (
        str(step.command)
        for step in recipe_for(CASES["gp2"]).steps
        if step.command.operation == "ModifyVolume"
    )
    assert "--volume-id '<volume-id>' --volume-type gp3" in small
    assert "--throughput" not in small
    assert "--throughput 250" in big
    assert "--iops '<iops>'" in big


def test_a_hostile_name_stays_a_name_or_gets_no_commands():
    name = "x; rm -rf ~ $(id)"
    recipe = recipe_for(finding("idle-load-balancers", "elb:classic", name))
    for step in recipe.steps:
        assert name in shlex.split(str(step.command))
    assert recipe_for(finding("idle-load-balancers", "elb:classic", "file:///etc/passwd")) is None


def test_a_key_is_switched_off_before_it_is_deleted_and_replaced_only_if_used():
    def operations(name):
        return [step.command.operation for step in recipe_for(CASES[name]).steps]

    assert operations("unused-key") == [
        "GetAccessKeyLastUsed",
        "UpdateAccessKey",
        "DeleteAccessKey",
    ]
    assert operations("old-key")[1] == "CreateAccessKey", "something still uses that one"


def test_someone_is_let_in_before_everyone_is_shut_out():
    operations = [step.command.operation for step in recipe_for(CASES["open-group"]).steps]
    assert operations.index("AuthorizeSecurityGroupIngress") < operations.index(
        "RevokeSecurityGroupIngress"
    )


def test_expiring_logs_is_said_to_be_permanent():
    """It reads like a setting, and it deletes everything older."""
    assert recipe_for(CASES["logs"]).permanent


def test_a_group_gets_the_steps_for_each_problem_it_has():
    both = CASES["group"]
    one = finding(both.check, both.resource.kind, "api", advice="Resume the suspended processes.")
    assert len(recipe_for(both).steps) == 4
    assert [s.command.operation for s in recipe_for(one).steps][1:] == ["ResumeProcesses"]


def test_a_deployment_name_fits_however_long_the_database_is_called():
    name = "a" * 63
    found = finding("databases-past-support", "rds:db", name, arn=f"{RDS}:db:{name}")
    (deployment,) = [
        step.command.params["BlueGreenDeploymentName"]
        for step in recipe_for(found).steps
        if "BlueGreenDeploymentName" in step.command.params
    ]
    assert len(deployment) <= 60


def test_a_functions_environment_isnt_printed():
    (asked,) = [
        step.command
        for step in recipe_for(CASES["old-function"]).steps
        if step.command.operation == "GetFunctionConfiguration"
    ]
    assert asked.query and "Environment" not in asked.query


def test_the_sample_account_has_the_commands_it_should():
    """The advice is matched by its words, so rewording a check has to fail here."""
    found = {f.resource.id: f for f in demo.build().findings if recipe_for(f)}
    for resource in ("batch-workers", "api-asg", "data-pipeline", "staging-alb-latency"):
        assert resource in found, resource
    checks = {(f.check, f.resource.id) for f in found.values()}
    single = [f for f in demo.build().findings if f.check == "ecs-services-at-risk"]
    assert {f.resource.id for f in single if recipe_for(f)} == {"main/checkout-worker"}, checks
