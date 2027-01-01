"""The sample account.

`preflight demo` is the first thing most people run, and it runs the real
checks — so these tests are really testing the whole pipeline end to end:
every shipped check, two regions, metrics, pricing, grouping and both output
formats. They also pin the near-misses, because the sample is only
convincing if the guards visibly hold.
"""

from __future__ import annotations

import json

from preflight import demo
from preflight.core.report import write


def report():
    return demo.build()


def test_every_check_runs_and_nothing_is_skipped():
    result = report()
    assert len(result.outcomes) == 39
    assert all(outcome.ran for outcome in result.outcomes)
    assert result.complete


def test_the_sample_is_worth_reading():
    result = report()
    assert result.findings
    assert result.monthly_usd > 0
    assert result.by_severity["high"] >= 1, "a sample with nothing serious isn't a sample"
    assert len(result.headline) == 3
    assert result.spend is not None
    assert 0 < result.share_of_spend < 1


def test_it_is_marked_as_sample_data_everywhere():
    result = report()
    assert result.demo
    assert json.loads(result.to_json())["scan"]["demo"] is True


def test_it_covers_more_than_one_region():
    regions = {finding.resource.region for finding in report().findings}
    assert len(regions) > 1


def found_ids(result) -> set[str]:
    return {finding.resource.id for finding in result.findings}


def test_the_guards_hold_on_the_sample_account():
    """Each of these is in the data precisely so a check can decline it."""
    ids = {f.resource.id for f in report().findings if f.module == "cost"}

    assert "vol-0a1b2c3d4e5f60003" not in ids, "detached three days ago"
    assert "vol-0f9e8d7c6b5a40002" not in ids, "tagged preflight:ignore"
    assert "eipalloc-0123456789abcdef2" not in ids, "attached to an instance"
    assert "nat-0123456789abcdef1" not in ids, "moving real traffic"
    assert "prod-alb" not in ids, "healthy targets and requests"
    assert "i-0dd1ce4455667702" not in ids, "stopped less than a month ago"
    assert "i-0b5a9c1d2e3f40002" not in ids, "busy, and in an autoscaling group"
    assert "snap-0123456789abcdef1" not in ids, "an AMI depends on it"
    assert "snap-0123456789abcdef2" not in ids, "three weeks old"
    assert "app-prod" not in ids, "a running database, with connections"
    assert "app-prod-recent" not in ids, "a recent manual snapshot, shared with one account"


def test_the_findings_that_should_be_there_are():
    ids = found_ids(report())
    assert "vol-0a1b2c3d4e5f60001" in ids, "500 GB detached for seven months"
    assert "nat-0123456789abcdef0" in ids, "no bytes in a fortnight"
    assert "legacy-site-elb" in ids, "a classic balancer with no instances"
    assert "analytics-staging" in ids, "a stopped database still billing storage"
    assert "i-0b5a9c1d2e3f40001" in ids, "an instance at 3% CPU"


def test_the_api_disks_could_be_gp3_and_the_ones_to_delete_are_not_counted():
    (disks,) = [f for f in report().findings if f.check == "gp2-volumes"]
    assert disks.monthly_usd == 15.0
    assert "api-1-data" in disks.evidence[0]
    assert "staging-api-data" not in disks.evidence[0], "its instance has been stopped for months"
    assert "jenkins-data" not in disks.evidence[0], "attached to nothing"


def test_only_the_rehearsal_database_has_nobody_connecting_to_it():
    (idle,) = [f for f in report().findings if f.check == "idle-databases"]
    assert idle.resource.id == "migration-rehearsal"
    assert round(idle.monthly_usd, 2) == 104.95


def test_every_cost_finding_shows_its_arithmetic():
    for finding in report().findings:
        if finding.module != "cost":
            continue
        assert finding.estimate is not None, finding.title
        assert finding.estimate.basis.endswith("."), finding.title
        assert finding.monthly_usd > 0
        assert finding.evidence
        assert finding.recommendation


def test_observability_findings_claim_no_saving():
    """Nothing here is worth a number, and the sample mustn't pretend otherwise."""
    observed = [f for f in report().findings if f.module == "observability"]
    assert observed
    assert all(finding.estimate is None for finding in observed)


def test_the_sample_is_observed_as_well_as_costed():
    ids = found_ids(report())
    assert "ops-alerts" in ids, "two database alarms, and nobody confirmed the email"
    assert "staging-alb-latency" in ids, "muted during an incident, never unmuted"
    assert "reports-eu" in ids, "a database no alarm mentions"
    assert "/aws/lambda/image-resizer" in ids, "84 GB, kept forever"
    assert "/aws/rds/instance/reports-eu/slowquery" in ids, "kept forever, in Ireland"


def test_the_observability_guards_hold_on_the_sample_account():
    ids = {f.resource.id for f in report().findings if f.module == "observability"}
    assert "prod-alb-5xx" not in ids, "pages someone who's subscribed"
    assert "web-cpu-high" not in ids, "scales the web tier, tells nobody on purpose"
    assert "app-prod-cpu" not in ids, "reported once, under its topic"
    assert "prod-alb" not in ids, "watched by prod-alb-5xx"
    assert "app-prod" not in ids, "watched, even if the alarms go nowhere"
    assert "/ecs/app-prod" not in ids, "thirty days' retention"
    assert "/aws/lambda/healthcheck" not in ids, "too small to matter"
    assert "/ecs/report-builder" not in ids, "two days old"


def test_security_findings_claim_no_saving():
    secured = [f for f in report().findings if f.module == "security"]
    assert secured
    assert all(finding.estimate is None for finding in secured)


def test_the_sample_is_secured_as_well():
    ids = found_ids(report())
    assert "root" in ids, "the access key from the first week's CLI setup"
    assert "sam" in ids, "signs in every week, no MFA"
    assert "jordan-contractor" in ids, "a contractor's password, unused for months"
    assert "AKIAEXAMPLECILEGACY1" in ids, "CI moved to OIDC and left this behind"
    assert "sg-0db0deb000000db01" in ids, "Postgres open to the world"
    assert "sg-0b0057000000b0571" in ids, "SSH open to the world"
    assert "app-exports" in ids, "made public for a demo"
    assert "migration-rehearsal" in ids, "a copy of production, on the open Postgres group"
    assert "app-prod-for-audit" in ids, "a database anyone can restore"
    assert "snap-0123456789abcdef3" in ids, "made public to send to a contractor"
    assert "reports-eu-archive" in ids, "nothing stops it going public"
    assert "eu-west-1" in ids, "the only trail is in us-east-1"


def test_the_security_guards_hold_on_the_sample_account():
    ids = found_ids(report())
    assert "maya" not in ids, "has MFA"
    assert "new-hire" not in ids, "started this week"
    assert "AKIAEXAMPLEDEPLOY001" not in ids, "used today"
    assert "AKIAEXAMPLECILEGACY2" not in ids, "already inactive"
    assert "sg-0a11ce0000000web1" not in ids, "80 and 443 are a web server's job"
    assert "sg-0001d0000000rdp01" not in ids, "open, but nothing uses it"
    assert "sg-0e0000000000eu001" not in ids, "only open to the VPC"
    assert "app-user-uploads" not in ids, "private and blocked"
    assert "marketing-site" not in ids, "public on purpose, and tagged to say so"
    assert "ami-0a6e27000000b0b01" not in ids, "published for customers, and tagged so"
    assert "sydney-pilot" not in ids, "not in a scanned region"


def test_reliability_findings_claim_no_saving():
    reliable = [f for f in report().findings if f.module == "reliability"]
    assert reliable
    assert all(finding.estimate is None for finding in reliable)


def test_the_sample_can_break_as_well():
    ids = found_ids(report())
    assert "reports-eu" in ids, "backups off for an import, and never back on"
    assert "prod-admin" in ids, "both targets failing a health check for a page that's gone"
    assert "main/notifications" in ids, "crash-looping since a secret was rotated"
    assert "main/checkout-worker" in ids, "one task, one subnet"
    assert "api-asg" in ids, "deaf to its load balancer's health checks"
    assert "batch-workers" in ids, "healing suspended to debug an AMI, last spring"
    assert "5e0c1a52-7d3b-4c1e-9a64-0c8d2f6b1a01" in ids, "the shop's, imported by hand"
    assert "5e0c1a52-7d3b-4c1e-9a64-0c8d2f6b1a03" in ids, "its validation record was deleted"


def test_the_reliability_guards_hold_on_the_sample_account():
    reliable = {f.resource.id for f in report().findings if f.module == "reliability"}
    assert "app-prod" not in reliable, "Multi-AZ, with a week of backups"
    assert "prod" not in reliable, "one target, but a scaling group replaces it"
    assert "staging" not in reliable, "tagged staging"
    assert "nightly-etl" not in reliable, "one zone, but parked at zero"
    assert "main/web" not in reliable, "three tasks in two subnets"
    assert "main/preview" not in reliable, "a preview environment"
    assert "5e0c1a52-7d3b-4c1e-9a64-0c8d2f6b1a02" not in reliable, "nothing serves it"
    assert "5e0c1a52-7d3b-4c1e-9a64-0c8d2f6b1a04" not in reliable, "ACM has it in hand"
    assert "main/report-builder" not in reliable, "two days old"


def test_delivery_findings_claim_no_saving():
    delivered = [f for f in report().findings if f.module == "delivery"]
    assert delivered
    assert all(finding.estimate is None for finding in delivered)


def test_the_sample_drifts_from_its_code():
    delivered = {f.resource.id for f in report().findings if f.module == "delivery"}
    assert "data-pipeline" in delivered, "update and rollback both failed, a month ago"
    assert "network" in delivered, "a port opened on the app's security group by hand"
    assert "main/checkout-worker" in delivered, ":latest in a repository where tags move"
    assert "main/notifications" in delivered, "an untagged image from another registry"
    assert "ami-0c0ffee000000beef" in delivered, "the reporting worker's image is gone"
    assert "ami-0123456789abcdef0" in delivered, "api-1 runs last spring's base image"


def test_the_delivery_guards_hold_on_the_sample_account():
    delivered = {f.resource.id for f in report().findings if f.module == "delivery"}
    assert "app-prod" not in delivered, "in sync, checked three days ago"
    assert "search" not in delivered, "failed this morning: someone's on it"
    assert "data-pipeline-Queues-1X2Y3Z" not in delivered, "fixed through its parent"
    assert "main/web" not in delivered, ":latest, but the repository's tags are immutable"
    assert "main/preview" not in delivered, "a preview environment"
    assert "main/report-builder" not in delivered, "two days old"
    assert "ami-0dead000000000001" not in delivered, "only a stopped instance uses it"
    assert "ami-0f00dba5e2026a001" not in delivered, "only a stopped instance, and recent"


def test_the_dates_move_with_the_calendar():
    """A sample that says "stopped in 2025" ages badly."""
    stopped = next(f for f in report().findings if f.check == "long-stopped-instances")
    assert "118 days" in stopped.title


def test_it_writes_the_json_export(tmp_path):
    path = write(report(), tmp_path)
    assert path.exists() and path.suffix == ".json"
    json.loads(path.read_text(encoding="utf-8"))


def test_it_can_be_redacted_like_any_other_report():
    hidden = report().redact()
    assert "123456789012" not in json.dumps(hidden.to_dict())
    assert hidden.monthly_usd == report().monthly_usd
    titles = [finding.title for finding in hidden.findings]
    assert "One user can administer the account" in titles, "prose is left as prose"


def test_two_runs_agree():
    """Nothing in the sample depends on dict ordering or the clock drifting."""
    first, second = report(), report()
    assert [f.id for f in first.findings] == [f.id for f in second.findings]
    assert first.monthly_usd == second.monthly_usd


def test_bus_factor_findings_claim_no_saving():
    depended = [f for f in report().findings if f.module == "bus-factor"]
    assert depended
    assert all(finding.estimate is None for finding in depended)


def test_the_sample_depends_on_one_person():
    depended = {f.check: f for f in report().findings if f.module == "bus-factor"}
    changes = depended["changes-from-few-people"]
    assert changes.title == "One person makes nearly every change"
    assert "maya made 58 changes (94%)" in changes.evidence[0], "Ireland's changes count too"
    assert any("(github-deploy)" in line for line in changes.evidence), "the pipeline isn't her"

    admins = depended["admins-one-or-many"]
    assert "maya" in admins.evidence[0]
    assert "directly and through the admins group" in admins.evidence[0]

    owners = depended["resources-without-owners"]
    assert owners.title == "3 resources with no owner"
    assert "thumbnailer, legacy-import and reports-eu-archive" in owners.evidence[2]


def test_the_bus_factor_guards_hold_on_the_sample_account():
    depended = {f.check: f for f in report().findings if f.module == "bus-factor"}
    changes = " ".join(depended["changes-from-few-people"].evidence)
    assert "jordan-contractor" not in changes, "failed attempts aren't changes"
    assert "autoscaling" not in changes, "AWS acting on its own isn't a person"
    assert "62 changes made by people" in changes, "sign-ins aren't changes"

    owners = " ".join(depended["resources-without-owners"].evidence)
    assert "staging-alb" not in owners, "tagged staging"
    assert "sam-scratch" not in owners, "a sandbox"
    assert "marketing-site" not in owners, "ignored on purpose"
    assert "main" not in owners.split("For example:")[1], "the network stack's VPC"


def test_the_sample_has_accepted_one_finding():
    result = report()
    (accepted,) = result.accepted
    assert accepted.finding.resource.id == "app-prod-before-v2-cutover"
    assert accepted.acceptance.by == "maya"
    assert accepted.acceptance.until > result.finished_at.date()
    assert "app-prod-before-v2-cutover" not in found_ids(result)
    assert not result.lapsed and not result.unused_acceptances
    assert json.loads(result.to_json())["summary"]["accepted"] == 1


def test_the_sample_report_shows_what_accepting_looks_like():
    from preflight import ui

    with ui.console.capture() as captured:
        ui.print_report(report(), paged=False)
    text = " ".join(captured.get().split())
    assert "1 more was accepted in preflight.toml and isn't counted here" in text
    assert "Accepted: The rollback point for the v2 cutover." in text


def test_the_sample_has_one_database_stored_unencrypted():
    found = {
        finding.resource.id
        for finding in report().findings
        if finding.check == "unencrypted-storage" and finding.resource.kind.startswith("rds:")
    }
    assert found == {"reports-eu"}, "app-prod is encrypted, and the rehearsal copy is staging"


def test_the_sample_has_unencrypted_disks_in_both_regions():
    found = {
        finding.resource.region: finding
        for finding in report().findings
        if finding.check == "unencrypted-storage" and finding.resource.kind == "ec2:ebs-volumes"
    }
    assert set(found) == {"us-east-1", "eu-west-1"}
    assert "staging-api-root" in found["us-east-1"].evidence[0]
    assert "jenkins-data" not in found["us-east-1"].evidence[0], "encrypted"
    assert "legal-hold-2024" not in found["eu-west-1"].evidence[0], "ignored"


def test_the_sample_encrypts_new_disks_in_one_region_only():
    found = {
        finding.resource.region: finding.level.label
        for finding in report().findings
        if finding.check == "unencrypted-storage" and finding.resource.kind == "ec2:ebs-volumes"
    }
    assert found == {"us-east-1": "low", "eu-west-1": "medium"}


# --- upgrades -------------------------------------------------------------


def upgrades(check):
    return {f.resource.id: f for f in report().findings if f.check == check}


def test_the_sample_pays_extra_for_one_database_and_will_for_another():
    found = upgrades("databases-past-support")
    assert set(found) == {"reports-eu", "app-prod"}, "the rehearsal copy is staging"
    assert found["reports-eu"].monthly_usd == 146.0
    assert found["app-prod"].estimate is None, "nothing to save until it starts"
    assert any("$292 a month" in line for line in found["app-prod"].evidence), "with its standby"


def test_the_sample_has_one_kubernetes_cluster_nobody_upgraded():
    (finding,) = upgrades("kubernetes-past-support").values()
    assert finding.resource.id == "ml-training", "ml-serving is up to date"
    assert finding.monthly_usd == 365.0


def test_the_sample_has_a_function_that_cant_be_changed():
    found = upgrades("functions-on-retired-runtimes")
    assert set(found) == {"billing-webhooks", "thumbnailer"}, "sam-scratch is a sandbox"
    assert found["thumbnailer"].level.label == "high"
    assert "Lambda refuses changes" in found["thumbnailer"].evidence[1]
