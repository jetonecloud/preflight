"""Functions on retired runtimes: unpatched, unchangeable, or nearly."""

from __future__ import annotations

from datetime import UTC, datetime

from conftest import denied, make_context, run, tags

from preflight.core.findings import Confidence, Severity
from preflight.core.scan import run_check
from preflight.modules.upgrades.functions import FUNCTIONS_ON_RETIRED_RUNTIMES

#: The table's dates are real ones, so these tests pick a day to stand on.
TODAY = datetime(2026, 12, 23, tzinfo=UTC)


def arn(name):
    return f"arn:aws:lambda:us-east-1:123456789012:function:{name}"


def account(*functions, tagged=None):
    return {
        "list_functions": {
            "Functions": [
                {
                    "FunctionName": name,
                    "FunctionArn": arn(name),
                    "Environment": {"Variables": {"DB_PASSWORD": "hunter2"}},
                    **({"Runtime": runtime} if runtime else {"PackageType": "Image"}),
                }
                for name, runtime in functions
            ]
        },
        "get_resources": {
            "ResourceTagMappingList": [
                {"ResourceARN": arn(name), "Tags": tags(**pairs)}
                for name, pairs in (tagged or {}).items()
            ]
        },
    }


def found(*functions, now=TODAY, **kwargs):
    outcome = run(FUNCTIONS_ON_RETIRED_RUNTIMES, account(*functions, **kwargs), now=now)
    assert outcome.status == "ran", outcome.reason
    return outcome.findings


def test_a_retired_runtime_is_unpatched():
    (finding,) = found(("mailer", "nodejs18.x"))
    assert finding.title == "Node.js 18 no longer gets security patches"
    assert finding.level is Severity.MEDIUM
    assert "1 September 2025" in finding.evidence[0]
    assert "31 August 2027" in finding.evidence[1]
    assert "nodejs24.x" in finding.recommendation
    assert finding.estimate is None


def test_a_function_that_cant_be_changed_is_high():
    (finding,) = found(("resizer", "nodejs12.x"))
    assert finding.title == "Can't be updated: Node.js 12 is retired"
    assert finding.level is Severity.HIGH


def test_the_same_function_gets_worse_with_time():
    levels = [
        [finding.level for finding in found(("api", "python3.11"), now=now)]
        for now in (
            datetime(2027, 1, 1, tzinfo=UTC),
            datetime(2027, 5, 1, tzinfo=UTC),
            datetime(2027, 7, 15, tzinfo=UTC),
            datetime(2027, 9, 1, tzinfo=UTC),
        )
    ]
    assert levels == [[], [Severity.LOW], [Severity.MEDIUM], [Severity.HIGH]]


def test_java_moves_to_a_newer_linux_not_a_newer_java():
    (finding,) = found(("billing", "java8"))
    assert "java8.al2023" in finding.recommendation


def test_a_production_tag_makes_it_certain():
    (finding,) = found(("mailer", "nodejs18.x"), tagged={"mailer": {"Environment": "production"}})
    assert finding.confidence is Confidence.HIGH
    assert found(("mailer", "nodejs18.x"))[0].confidence is Confidence.MEDIUM


def test_current_container_unknown_sandbox_and_ignored_functions_are_quiet():
    assert (
        found(
            ("current", "python3.14"),
            ("container", None),
            ("from-the-future", "cobol85"),
            ("scratch", "nodejs12.x"),
            ("kept", "nodejs12.x"),
            tagged={
                "scratch": {"Environment": "sandbox"},
                "kept": {"preflight:ignore": "retired with the old site"},
            },
        )
        == ()
    )


def test_environment_variables_are_neither_reported_nor_kept():
    ctx = make_context(account(("mailer", "nodejs18.x")), now=TODAY)
    (finding,) = run_check(ctx, FUNCTIONS_ON_RETIRED_RUNTIMES).findings
    assert "hunter2" not in str(finding.to_dict())
    assert "hunter2" not in repr(ctx._reads)


def test_a_missing_permission_skips_the_check_and_names_it():
    outcome = run(FUNCTIONS_ON_RETIRED_RUNTIMES, {"list_functions": denied("ListFunctions")})
    assert outcome.status == "skipped"
    assert outcome.missing_action == "lambda:ListFunctions"
