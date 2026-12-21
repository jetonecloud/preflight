"""Databases the internet can connect to."""

from __future__ import annotations

import pytest
from conftest import denied, findings, run, tags

from preflight.core.findings import Confidence, Severity
from preflight.modules.security.databases import PUBLIC_DATABASES

GROUP = "sg-0123456789abcdef0"


def rule(port=5432, to=None, protocol="tcp", cidr="0.0.0.0/0", v6=None):
    ports = {} if protocol == "-1" else {"FromPort": port, "ToPort": to or port}
    return {
        "IpProtocol": protocol,
        "IpRanges": [{"CidrIp": cidr}] if cidr else [],
        "Ipv6Ranges": [{"CidrIpv6": v6}] if v6 else [],
        **ports,
    }


def account(*rules, group_id=GROUP, **database):
    return {
        "describe_db_instances": {
            "DBInstances": [
                {
                    "DBInstanceIdentifier": "app",
                    "DBInstanceStatus": "available",
                    "Engine": "postgres",
                    "PubliclyAccessible": True,
                    "Endpoint": {"Address": "app.rds.example", "Port": 5432},
                    "VpcSecurityGroups": [{"VpcSecurityGroupId": GROUP, "Status": "active"}],
                    "TagList": [],
                    **database,
                }
            ]
        },
        "describe_security_groups": {
            "SecurityGroups": [{"GroupId": group_id, "IpPermissions": list(rules)}]
        },
    }


def test_flags_a_database_anyone_can_connect_to():
    found = findings(PUBLIC_DATABASES, account(rule()))
    assert len(found) == 1
    finding = found[0]
    assert finding.title == "postgres database open to the internet"
    assert finding.resource.id == "app"
    assert finding.resource.arn == "arn:aws:rds:us-east-1:123456789012:db:app"
    assert finding.level is Severity.HIGH
    assert finding.confidence is Confidence.HIGH
    assert GROUP in finding.evidence[0]
    assert "port 5432" in finding.evidence[0]


@pytest.mark.parametrize(
    "opening",
    [
        rule(protocol="-1"),
        rule(1024, to=65535),
        rule(cidr=None, v6="::/0"),
        rule(protocol="6"),
    ],
)
def test_every_way_of_letting_everyone_in_counts(opening):
    assert findings(PUBLIC_DATABASES, account(opening))[0].level is Severity.HIGH


def test_it_is_the_databases_own_port_that_matters():
    moved = account(rule(6000), Endpoint={"Port": 6000})
    assert findings(PUBLIC_DATABASES, moved)[0].level is Severity.HIGH
    elsewhere = account(rule(443))
    assert findings(PUBLIC_DATABASES, elsewhere)[0].level is Severity.LOW


@pytest.mark.parametrize("closed", [rule(cidr="203.0.113.7/32"), rule(protocol="udp")])
def test_a_public_address_behind_a_closed_group_is_a_gentle_finding(closed):
    found = findings(PUBLIC_DATABASES, account(closed))
    assert found[0].title == "postgres database with a public address"
    assert found[0].level is Severity.LOW
    assert found[0].confidence is Confidence.MEDIUM


def test_a_private_database_is_fine_whatever_its_group_says():
    outcome = run(PUBLIC_DATABASES, account(rule(), PubliclyAccessible=False))
    assert outcome.findings == ()
    assert outcome.examined == 1


def test_staging_is_reported_when_open_but_not_for_its_address_alone():
    staging = {"TagList": tags(Environment="staging")}
    found = findings(PUBLIC_DATABASES, account(rule(), **staging))
    assert found[0].level is Severity.HIGH
    assert any("not production" in line for line in found[0].evidence)
    assert findings(PUBLIC_DATABASES, account(rule(cidr="10.0.0.0/8"), **staging)) == ()


def test_a_group_we_cannot_see_is_not_called_open_or_closed():
    shared = account(rule(), group_id="sg-0fedcba9876543210")
    assert findings(PUBLIC_DATABASES, shared) == ()


def test_a_stopped_database_comes_back():
    found = findings(PUBLIC_DATABASES, account(rule(), DBInstanceStatus="stopped"))
    assert any("7 days" in line for line in found[0].evidence)


def test_a_database_on_its_way_out_is_left_alone():
    assert findings(PUBLIC_DATABASES, account(rule(), DBInstanceStatus="deleting")) == ()


def test_respects_the_ignore_tag():
    tagged = account(rule(), TagList=tags(**{"preflight:ignore": "honeypot"}))
    assert findings(PUBLIC_DATABASES, tagged) == ()


def test_missing_security_group_permission_skips_rather_than_guesses():
    responses = account(rule())
    responses["describe_security_groups"] = denied("DescribeSecurityGroups")
    outcome = run(PUBLIC_DATABASES, responses)
    assert outcome.status == "skipped"
    assert outcome.missing_action == "ec2:DescribeSecurityGroups"
