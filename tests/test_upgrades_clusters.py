"""EKS clusters past standard support: what's charged, what's forced, what's early."""

from __future__ import annotations

from datetime import timedelta

import pytest
from conftest import NOW, denied, findings, run

from preflight.core.findings import Confidence, Severity
from preflight.modules.upgrades.clusters import KUBERNETES_PAST_SUPPORT


def version(name, ends_in):
    ends = NOW + timedelta(days=ends_in)
    return {
        "clusterVersion": name,
        "endOfStandardSupportDate": ends,
        "endOfExtendedSupportDate": ends + timedelta(days=365),
    }


VERSIONS = [version("1.30", -400), version("1.33", -90), version("1.35", 60), version("1.37", 300)]


def eks(clusters, versions=None):
    """`clusters` maps a name to whatever `DescribeCluster` adds to it."""
    return {
        "list_clusters": {"clusters": list(clusters)},
        "describe_cluster": lambda name: {
            "cluster": {"name": name, "status": "ACTIVE", **clusters[name]}
        },
        "describe_cluster_versions": {
            "clusterVersions": VERSIONS if versions is None else versions
        },
    }


def test_extended_support_is_priced_as_what_it_adds():
    (finding,) = findings(KUBERNETES_PAST_SUPPORT, eks({"main": {"version": "1.33"}}))
    assert finding.title == "Paying for extended support of Kubernetes 1.33"
    assert finding.monthly_usd == pytest.approx(365)
    assert finding.level is Severity.HIGH
    assert finding.resource.arn == "arn:aws:eks:us-east-1:123456789012:cluster/main"
    assert "1.37" in finding.recommendation


def test_the_end_of_extended_support_is_a_forced_upgrade():
    (finding,) = findings(KUBERNETES_PAST_SUPPORT, eks({"main": {"version": "1.30"}}))
    assert finding.title == "Kubernetes 1.30 is due a forced upgrade"
    assert finding.estimate is None
    assert finding.level is Severity.HIGH


def test_opting_out_is_a_forced_upgrade_not_a_bill():
    policy = {"upgradePolicy": {"supportType": "STANDARD"}}
    (finding,) = findings(KUBERNETES_PAST_SUPPORT, eks({"main": {"version": "1.33", **policy}}))
    assert finding.title == "Kubernetes 1.33 is due a forced upgrade"
    assert finding.estimate is None
    assert "upgrade policy is STANDARD" in finding.evidence[0]


def test_support_ending_soon_claims_no_saving():
    (finding,) = findings(KUBERNETES_PAST_SUPPORT, eks({"main": {"version": "1.35"}}))
    assert finding.title == "Kubernetes 1.35 leaves standard support in 60 days"
    assert finding.estimate is None
    assert finding.level is Severity.LOW
    assert finding.confidence is Confidence.MEDIUM
    assert "$365 a month more" in finding.evidence[1]


def test_an_opted_out_cluster_is_warned_louder():
    policy = {"upgradePolicy": {"supportType": "STANDARD"}}
    (finding,) = findings(KUBERNETES_PAST_SUPPORT, eks({"main": {"version": "1.35", **policy}}))
    assert finding.level is Severity.MEDIUM
    assert "by itself" in finding.evidence[1]


def test_a_sandbox_is_left_alone_until_it_costs_something():
    sandbox = {"tags": {"Environment": "dev"}}
    clusters = {"early": {"version": "1.35", **sandbox}, "late": {"version": "1.33", **sandbox}}
    (finding,) = findings(KUBERNETES_PAST_SUPPORT, eks(clusters))
    assert finding.resource.id == "late"


def test_supported_ignored_unknown_and_unfinished_clusters_are_quiet():
    outcome = run(
        KUBERNETES_PAST_SUPPORT,
        eks(
            {
                "current": {"version": "1.37"},
                "ignored": {"version": "1.33", "tags": {"preflight:ignore": "moving to ECS"}},
                "unheard-of": {"version": "1.99"},
                "going": {"version": "1.33", "status": "DELETING"},
            }
        ),
    )
    assert outcome.status == "ran"
    assert outcome.findings == ()
    assert outcome.examined == 4


def test_no_versions_means_no_claims():
    assert findings(KUBERNETES_PAST_SUPPORT, eks({"main": {"version": "1.33"}}, versions=[])) == ()


def test_a_region_with_no_clusters_costs_one_call():
    responses = eks({})
    responses["describe_cluster_versions"] = denied("DescribeClusterVersions")
    assert run(KUBERNETES_PAST_SUPPORT, responses).status == "ran"


def test_a_missing_permission_skips_the_check_and_names_it():
    responses = eks({"main": {"version": "1.33"}})
    responses["describe_cluster_versions"] = denied("DescribeClusterVersions")
    outcome = run(KUBERNETES_PAST_SUPPORT, responses)
    assert outcome.status == "skipped"
    assert outcome.missing_action == "eks:DescribeClusterVersions"
