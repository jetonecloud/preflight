"""Changes that come from one or two people."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError
from conftest import StubSession, denied, findings, make_context, run

from preflight.core.findings import Confidence, Severity
from preflight.core.scan import run_check
from preflight.modules.bus_factor.changes import CHANGES_FROM_FEW_PEOPLE as CHECK
from preflight.modules.bus_factor.changes import MAX_EVENTS_PER_REGION

_ids = iter(range(10**9))


def event(identity, source="ec2.amazonaws.com", name="RunInstances", **extra):
    record = {"eventSource": source, "eventName": name, "userIdentity": identity, **extra}
    return {"EventId": f"e-{next(_ids)}", "CloudTrailEvent": json.dumps(record)}


def sso(person):
    role = "AWSReservedSSO_AdministratorAccess_0123456789abcdef"
    return {
        "type": "AssumedRole",
        "arn": f"arn:aws:sts::123456789012:assumed-role/{role}/{person}",
        "sessionContext": {"sessionIssuer": {"userName": role}},
    }


def role(name, session="run-1", console=False):
    return {
        "type": "AssumedRole",
        "arn": f"arn:aws:sts::123456789012:assumed-role/{name}/{session}",
        "sessionContext": {
            "sessionIssuer": {"userName": name},
            "attributes": {"sessionCredentialFromConsole": "true" if console else "false"},
        },
    }


def user(name):
    return {"type": "IAMUser", "userName": name, "arn": f"arn:aws:iam::123456789012:user/{name}"}


ROOT = {"type": "Root", "arn": "arn:aws:iam::123456789012:root"}


def history(*events, passwords=("alice",)):
    def login_profile(UserName):
        if UserName in passwords:
            return {"LoginProfile": {"UserName": UserName}}
        raise ClientError({"Error": {"Code": "NoSuchEntity", "Message": "none"}}, "GetLoginProfile")

    return {"lookup_events": {"Events": list(events)}, "get_login_profile": login_profile}


def many(identity, count, **extra):
    return [event(identity, **extra) for _ in range(count)]


def test_a_team_sharing_the_work_is_fine():
    team = many(sso("ana"), 10) + many(sso("ben"), 10) + many(sso("cy"), 10)
    outcome = run(CHECK, history(*team))
    assert outcome.findings == ()
    assert outcome.examined == 30


def test_flags_one_person_doing_everything():
    (found,) = findings(CHECK, history(*many(sso("ana"), 40)))
    assert found.title == "Every change made by hand came from one person"
    assert found.level is Severity.MEDIUM
    assert found.confidence is Confidence.MEDIUM
    assert found.resource.id == "account"
    assert found.resource.region == "global"
    assert found.evidence[0] == (
        "40 changes made by people in the last 30 days. ana made 40 changes (100%)."
    )
    assert "Nobody else made a change." in found.evidence
    assert "Nothing was changed by a pipeline or other automation." in found.evidence
    assert "someone other than ana" in found.recommendation


def test_one_person_with_a_little_help():
    changes = many(sso("ana"), 46) + many(sso("ben"), 4)
    (found,) = findings(CHECK, history(*changes))
    assert found.title == "One person makes nearly every change"
    assert "ana made 46 changes (92%)" in found.evidence[0]
    assert "ben" not in found.evidence[0]
    assert "2 people made any change at all." in found.evidence


def test_two_people_is_low_severity():
    changes = many(sso("ana"), 25) + many(sso("ben"), 20) + many(sso("cy"), 2)
    (found,) = findings(CHECK, history(*changes))
    assert found.title == "Two people make nearly every change"
    assert found.level is Severity.LOW


def test_automation_isnt_a_person():
    changes = many(sso("ana"), 25) + many(role("github-deploy"), 200)
    (found,) = findings(CHECK, history(*changes))
    assert found.evidence[0].startswith("25 changes made by people")
    assert any(
        "200 changes came from automation (github-deploy)" in line for line in found.evidence
    )


def test_an_account_run_by_its_pipeline_is_fine():
    changes = many(sso("ana"), 5) + many(role("github-deploy"), 500)
    assert findings(CHECK, history(*changes)) == ()


def test_a_console_session_is_a_person_whatever_the_role():
    (found,) = findings(CHECK, history(*many(role("Admin", "dana", console=True), 30)))
    assert "dana made 30 changes" in found.evidence[0]


def test_an_iam_user_with_a_password_is_a_person_and_one_without_is_not():
    changes = many(user("alice"), 30) + many(user("ci-bot"), 30)
    (found,) = findings(CHECK, history(*changes, passwords=("alice",)))
    assert "alice made 30 changes (100%)" in found.evidence[0]
    assert any("(ci-bot)" in line for line in found.evidence)


def test_the_password_is_asked_about_once_per_user():
    session = StubSession(history(*many(user("alice"), 30)))
    run_check(make_context(session=session), CHECK)
    asked = session.clients[("iam", "us-east-1")].calls
    assert asked == [("get_login_profile", {"UserName": "alice"})]


def test_root_doing_the_work_is_called_out():
    (found,) = findings(CHECK, history(*many(ROOT, 30)))
    assert "the root user made 30 changes" in found.evidence[0]
    assert any("root user is doing day-to-day work" in line for line in found.evidence)


def test_what_isnt_a_change_isnt_counted():
    noise = (
        many(sso("ana"), 10, source="signin.amazonaws.com", name="ConsoleLogin")
        + many(sso("ana"), 10, errorCode="AccessDenied")
        + many({"type": "AWSService", "invokedBy": "autoscaling.amazonaws.com"}, 50)
        + many({**sso("ana"), "invokedBy": "cloudformation.amazonaws.com"}, 50)
        + many(sso("ana"), 10, readOnly=True)
    )
    outcome = run(CHECK, history(*noise, *many(sso("ana"), 10)))
    assert outcome.findings == (), "ten real changes is too few to judge"


def test_too_few_changes_to_judge():
    assert findings(CHECK, history(*many(sso("ana"), 19))) == ()


def test_an_event_seen_in_two_regions_counts_once():
    changes = many(sso("ana"), 15)
    outcome = run(CHECK, history(*changes), regions=("us-east-1", "eu-west-1"))
    assert outcome.findings == ()
    assert outcome.examined == 15


def test_asks_for_writes_in_a_window_of_at_least_a_month():
    ctx_session = StubSession(history(*many(sso("ana"), 30)))
    run_check(make_context(session=ctx_session, lookback_days=14), CHECK)
    client = ctx_session.clients[("cloudtrail", "us-east-1")]
    (method, params), *_ = client.calls
    assert method == "lookup_events"
    assert params["LookupAttributes"] == [{"AttributeKey": "ReadOnly", "AttributeValue": "false"}]
    assert (params["EndTime"] - params["StartTime"]).days == 30
    assert params["PaginationConfig"] == {"MaxItems": MAX_EVENTS_PER_REGION}


def test_a_busy_region_says_it_was_sampled():
    (found,) = findings(CHECK, history(*many(sso("ana"), MAX_EVENTS_PER_REGION)))
    assert any("Only the most recent 1,000 changes" in line for line in found.evidence)


def test_a_garbled_record_is_skipped():
    garbled = [{"EventId": "x", "CloudTrailEvent": "{not json"}, {"EventId": "y"}]
    outcome = run(CHECK, history(*garbled))
    assert outcome.ran and outcome.findings == ()


def test_missing_permission_skips_the_check():
    outcome = run(CHECK, {"lookup_events": denied("LookupEvents")})
    assert outcome.status == "skipped"
    assert outcome.missing_action == "cloudtrail:LookupEvents"
