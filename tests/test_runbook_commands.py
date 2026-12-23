"""Writing an AWS command down so that pasting it does what it says, and only that."""

from __future__ import annotations

import shlex

import pytest

from preflight.runbook.commands import Command, Fill, UnsafeValue
from preflight.runbook.steps import Effect, Step


def test_reads_like_the_cli_documentation():
    command = Command("ec2", "DeleteVolume", {"VolumeId": "vol-0abc"}, region="us-east-1")
    assert str(command) == "aws ec2 delete-volume --volume-id vol-0abc --region us-east-1"


def test_irregular_names_come_out_as_the_cli_spells_them():
    command = Command("rds", "DeleteDBInstance", {"FinalDBSnapshotIdentifier": "x"})
    assert str(command) == "aws rds delete-db-instance --final-db-snapshot-identifier x"


def test_switches_lists_and_structures():
    assert "--no-publicly-accessible" in str(Command("rds", "X", {"PubliclyAccessible": False}))
    assert "--multi-az" in str(Command("rds", "X", {"MultiAZ": True}))
    assert "--group-names a b" in str(Command("ec2", "X", {"GroupNames": ["a", "b"]}))
    nested = str(Command("ec2", "X", {"InstanceType": {"Value": "m5.large"}}))
    assert """--instance-type '{"Value": "m5.large"}'""" in nested


def test_a_wait_and_a_query():
    command = Command("ec2", "volume_available", {"VolumeIds": ["v"]}, wait=True)
    assert str(command) == "aws ec2 wait volume-available --volume-ids v"
    asked = Command("rds", "DescribeDBInstances", query="DBInstances[0].Engine")
    assert str(asked).endswith("--query 'DBInstances[0].Engine'")


def test_a_long_one_is_split_and_is_still_one_command():
    command = Command("logs", "PutRetentionPolicy", {"LogGroupName": "/a" * 40}, region="us-east-1")
    lines = str(command).splitlines()
    assert len(lines) == 3
    assert all(line.endswith("\\") for line in lines[:-1])


@pytest.mark.parametrize(
    "name",
    ["a; rm -rf ~", "$(whoami)", "`id`", "it's", 'say "hi"', "a b", "<x>", "*", "!!", "a\\b", "#1"],
)
def test_a_name_never_means_anything_to_the_shell(name):
    line = str(Command("cloudwatch", "EnableAlarmActions", {"AlarmNames": [name]}))
    assert shlex.split(line) == ["aws", "cloudwatch", "enable-alarm-actions", "--alarm-names", name]


def test_a_name_starting_with_a_dash_isnt_an_option():
    assert "--name=--force" in str(Command("x", "Y", {"Name": "--force"}))
    assert """--names '["-x"]'""" in str(Command("x", "Y", {"Names": ["-x"]}))


@pytest.mark.parametrize(
    "name",
    ["file:///etc/passwd", "FILEB://x", "https://example.com/x", "a\nb", "a\x1b[2J", "a\u202eb"],
)
def test_a_name_with_no_safe_spelling_is_refused(name):
    for params in ({"Name": name}, {"Names": [name]}):
        with pytest.raises(UnsafeValue):
            str(Command("x", "Y", params))


def test_what_to_fill_in_is_quoted_and_listed():
    command = Command("ec2", "X", {"InstanceType": {"Value": Fill("smaller-type")}}, region="r")
    assert command.fills == ("<smaller-type>",)
    assert "<smaller-type>" in shlex.split(str(command))[4]


def test_a_step_cant_be_called_something_it_isnt():
    with pytest.raises(ValueError, match="DeleteVolume"):
        Step(Effect.LOOK, "Look.", Command("ec2", "DeleteVolume"))
    with pytest.raises(ValueError, match="DescribeVolumes"):
        Step(Effect.CHANGE, "Change.", Command("ec2", "DescribeVolumes"))


def test_options_only_the_cli_has_are_quoted_and_filled_in_like_the_rest():
    command = Command("ec2", "X", {"GroupId": "sg-1"}, extra={"port": Fill("port"), "cidr": "a b"})
    assert str(command) == "aws ec2 x --group-id sg-1 --port '<port>' --cidr 'a b'"
    assert command.fills == ("<port>",)
