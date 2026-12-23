"""Databases past standard support: what's charged, what's forced, what's early."""

from __future__ import annotations

from datetime import timedelta

import pytest
from conftest import NOW, denied, findings, run, tags

from preflight.core.findings import Confidence, Severity
from preflight.modules.upgrades.databases import DATABASES_PAST_SUPPORT, OPTED_OUT


def major(version, ends_in, engine="postgres", extended_days=1095):
    """A major version whose standard support ends `ends_in` days from now."""
    ends = NOW + timedelta(days=ends_in)
    return {
        "Engine": engine,
        "MajorEngineVersion": version,
        "SupportedEngineLifecycles": [
            {
                "LifecycleSupportName": "open-source-rds-standard-support",
                "LifecycleSupportStartDate": NOW - timedelta(days=2000),
                "LifecycleSupportEndDate": ends,
            },
            {
                "LifecycleSupportName": "open-source-rds-extended-support",
                "LifecycleSupportStartDate": ends + timedelta(days=1),
                "LifecycleSupportEndDate": ends + timedelta(days=extended_days),
            },
        ],
    }


VERSIONS = [major("13", -100), major("14", 60), major("17", 1200)]


def database(name="app", version="13.9", **extra):
    return {
        "DBInstanceIdentifier": name,
        "DBInstanceStatus": "available",
        "DBInstanceClass": "db.m6g.large",
        "Engine": "postgres",
        "EngineVersion": version,
        **extra,
    }


def rds(*databases, versions=None):
    return {
        "describe_db_instances": {"DBInstances": list(databases)},
        "describe_db_major_engine_versions": {
            "DBMajorEngineVersions": VERSIONS if versions is None else versions
        },
    }


def test_a_version_past_support_is_priced_by_the_vcpu():
    (finding,) = findings(DATABASES_PAST_SUPPORT, rds(database()))
    assert finding.title == "Paying for extended support of PostgreSQL 13"
    assert finding.monthly_usd == pytest.approx(2 * 0.10 * 730)
    assert finding.level is Severity.HIGH
    assert finding.confidence is Confidence.HIGH
    assert "PostgreSQL 17 is supported until" in finding.recommendation


def test_the_standby_is_charged_for_too():
    (finding,) = findings(DATABASES_PAST_SUPPORT, rds(database(MultiAZ=True)))
    assert finding.monthly_usd == pytest.approx(4 * 0.10 * 730)
    assert any("standby" in line for line in finding.evidence)


def test_the_third_year_costs_double():
    versions = [major("13", -800), major("17", 1200)]
    (finding,) = findings(DATABASES_PAST_SUPPORT, rds(database(), versions=versions))
    assert finding.monthly_usd == pytest.approx(2 * 0.20 * 730)


def test_a_cluster_is_one_finding_for_all_its_instances():
    members = [
        database(
            name,
            "13.9",
            Engine="aurora-postgresql",
            DBClusterIdentifier="orders",
            DBInstanceClass="db.r6g.xlarge",
        )
        for name in ("orders-1", "orders-2")
    ]
    versions = [major("13", -100, engine="aurora-postgresql")]
    (finding,) = findings(DATABASES_PAST_SUPPORT, rds(*members, versions=versions))
    assert finding.resource.id == "orders"
    assert finding.resource.kind == "rds:cluster"
    assert finding.monthly_usd == pytest.approx(8 * 0.10 * 730)


def test_aurora_mysql_versions_are_matched_by_their_mysql_one():
    versions = [
        major("5.7", -800, engine="aurora-mysql"),
        major("8.0", 700, engine="aurora-mysql"),
    ]
    old = database("old", "5.7.mysql_aurora.2.11.4", Engine="aurora-mysql")
    new = database("new", "8.0.mysql_aurora.3.04.0", Engine="aurora-mysql")
    (finding,) = findings(DATABASES_PAST_SUPPORT, rds(old, new, versions=versions))
    assert finding.resource.id == "old"
    assert finding.monthly_usd == pytest.approx(2 * 0.10 * 730), "its third year isn't dearer"


def test_a_major_version_isnt_mistaken_for_a_longer_one():
    versions = [major("1", -100), major("13", 900)]
    assert findings(DATABASES_PAST_SUPPORT, rds(database(), versions=versions)) == ()


def test_serverless_has_no_figure_and_says_why():
    (finding,) = findings(DATABASES_PAST_SUPPORT, rds(database(DBInstanceClass="db.serverless")))
    assert finding.estimate is None
    assert finding.level is Severity.MEDIUM
    assert any("no figure" in line for line in finding.evidence)


def test_a_stopped_database_isnt_priced():
    (finding,) = findings(DATABASES_PAST_SUPPORT, rds(database(DBInstanceStatus="stopped")))
    assert finding.estimate is None
    assert finding.title == "PostgreSQL 13 is past standard support"


def test_opting_out_means_a_forced_upgrade_not_a_bill():
    (finding,) = findings(DATABASES_PAST_SUPPORT, rds(database(EngineLifecycleSupport=OPTED_OUT)))
    assert finding.title == "PostgreSQL 13 is due a forced upgrade"
    assert finding.estimate is None
    assert finding.level is Severity.HIGH


def test_the_end_of_extended_support_is_urgent_whatever_it_costs():
    small = database(DBInstanceClass="db.t2.micro")
    soon, over = (
        findings(DATABASES_PAST_SUPPORT, rds(small, versions=[major("13", -1000, extended_days=d)]))
        for d in (1050, 900)
    )
    assert soon[0].level is Severity.HIGH and soon[0].estimate is not None
    assert over[0].title == "PostgreSQL 13 is due a forced upgrade"
    assert over[0].estimate is None


# --- not yet --------------------------------------------------------------


def test_support_ending_soon_says_what_it_will_cost_without_claiming_a_saving():
    (finding,) = findings(DATABASES_PAST_SUPPORT, rds(database(version="14.7")))
    assert finding.title == "PostgreSQL 14 leaves standard support in 60 days"
    assert finding.estimate is None
    assert finding.level is Severity.LOW
    assert finding.confidence is Confidence.MEDIUM, "nothing says it's production"
    assert any("about $146 a month" in line for line in finding.evidence)


def test_the_last_month_and_a_forced_upgrade_are_more_pressing():
    close = rds(database(), versions=[major("13", 20)])
    forced = rds(database(version="14.7", EngineLifecycleSupport=OPTED_OUT))
    for responses in (close, forced):
        (finding,) = findings(DATABASES_PAST_SUPPORT, responses)
        assert finding.level is Severity.MEDIUM


def test_staging_is_left_alone_until_it_costs_something():
    staging = tags(Environment="staging")
    early = database("early", "14.7", TagList=staging)
    late = database("late", "13.9", TagList=staging)
    (finding,) = findings(DATABASES_PAST_SUPPORT, rds(early, late))
    assert finding.resource.id == "late"


# --- quiet ----------------------------------------------------------------


def test_a_supported_version_is_quiet():
    assert findings(DATABASES_PAST_SUPPORT, rds(database(version="17.2"))) == ()


def test_a_version_rds_gives_no_dates_for_is_quiet():
    undated = {"Engine": "postgres", "MajorEngineVersion": "13"}
    assert findings(DATABASES_PAST_SUPPORT, rds(database(), versions=[undated])) == ()


def test_ignored_and_deleted_databases_and_other_engines_are_quiet():
    quiet = (
        database("a", TagList=tags(**{"preflight:ignore": "leaving RDS"})),
        database("b", DBInstanceStatus="deleting"),
        database("c", Engine="oracle-ee"),
    )
    outcome = run(DATABASES_PAST_SUPPORT, rds(*quiet))
    assert outcome.findings == ()
    assert outcome.examined == 3


def test_a_missing_permission_skips_the_check_and_names_it():
    responses = rds(database())
    responses["describe_db_major_engine_versions"] = denied("DescribeDBMajorEngineVersions")
    outcome = run(DATABASES_PAST_SUPPORT, responses)
    assert outcome.status == "skipped"
    assert outcome.missing_action == "rds:DescribeDBMajorEngineVersions"


def test_a_region_with_no_databases_isnt_asked_about_versions():
    responses = rds()
    responses["describe_db_major_engine_versions"] = denied("DescribeDBMajorEngineVersions")
    assert run(DATABASES_PAST_SUPPORT, responses).status == "ran"
