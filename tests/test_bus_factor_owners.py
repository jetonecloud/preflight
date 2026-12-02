"""Resources with no owner."""

from __future__ import annotations

from conftest import denied, findings, run, tags

from preflight.core.findings import Confidence, Severity
from preflight.modules.bus_factor.owners import RESOURCES_WITHOUT_OWNERS as CHECK
from preflight.modules.bus_factor.owners import kind_of, owner_key

_ids = iter(range(10**6))


def resource(kind="instance", **tag_pairs):
    arn = f"arn:aws:ec2:us-east-1:123456789012:{kind}/{kind[:3]}-{next(_ids)}"
    return {"ResourceARN": arn, "Tags": tags(**tag_pairs)}


def bucket(name, **tag_pairs):
    return {"ResourceARN": f"arn:aws:s3:::{name}", "Tags": tags(**tag_pairs)}


def account(*resources):
    return {"get_resources": {"ResourceTagMappingList": list(resources)}}


def test_everything_owned_is_fine():
    outcome = run(CHECK, account(resource(Owner="ana"), resource(Team="payments")))
    assert outcome.findings == ()
    assert outcome.examined == 2


def test_flags_resources_off_the_convention():
    (found,) = findings(
        CHECK,
        account(
            resource(Owner="ana"),
            resource(Owner="ben"),
            resource(Team="data"),
            resource(Name="mystery-box"),
            bucket("old-exports", Project="x"),
        ),
    )
    assert found.title == "2 resources with no owner"
    assert found.level is Severity.LOW
    assert found.confidence is Confidence.HIGH
    assert found.resource.id == "account"
    assert found.evidence[0] == (
        "3 of 5 tagged resources name an owner, most with the Owner tag. 2 don't."
    )
    assert found.evidence[1] == "By type: 1 ec2 instance, 1 s3 bucket."
    assert found.evidence[2] == "For example: mystery-box and old-exports."
    assert "Tag them with Owner like the rest" in found.recommendation


def test_production_with_no_owner_is_medium():
    (found,) = findings(CHECK, account(resource(Owner="ana"), resource(Environment="production")))
    assert found.level is Severity.MEDIUM
    assert "1 of them is tagged as production." in found.evidence


def test_flags_an_account_with_no_owner_tags_at_all():
    (found,) = findings(CHECK, account(*(resource(Name=f"box-{n}") for n in range(12))))
    assert found.title == "Nothing in the account says who owns it"
    assert found.evidence[0].startswith("None of the 12 tagged resources")
    assert "Pick one tag" in found.recommendation


def test_a_small_account_without_owner_tags_isnt_worth_mentioning():
    assert findings(CHECK, account(*(resource(Name=f"box-{n}") for n in range(9)))) == ()


def test_left_out_stack_resources_non_production_and_ignored():
    (found,) = findings(
        CHECK,
        account(
            resource(Owner="ana"),
            resource(**{"aws:cloudformation:stack-name": "network"}),
            resource(Environment="staging"),
            resource(**{"preflight:ignore": "true"}),
            resource(Name="orphan"),
        ),
    )
    assert found.title == "1 resource with no owner"
    assert any(
        "1 resource managed by CloudFormation wasn't counted" in line for line in found.evidence
    )


def test_an_empty_owner_tag_isnt_an_owner():
    (found,) = findings(CHECK, account(resource(Owner="ana"), resource(Owner=" ")))
    assert found.title == "1 resource with no owner"


def test_a_resource_seen_in_two_regions_counts_once():
    shared = bucket("logs", Name="logs")
    outcome = run(CHECK, account(resource(Owner="ana"), shared), regions=("us-east-1", "eu-west-1"))
    assert outcome.examined == 2
    (found,) = outcome.findings
    assert found.title == "1 resource with no owner"


def test_owner_keys_are_recognised_however_theyre_spelled():
    for key in ("Owner", "owner", "OwnerEmail", "technical-owner", "Team", "created_by"):
        assert owner_key({key: "x"}) == key
    for key in ("Name", "Project", "CostCenter", "aws:createdBy"):
        assert owner_key({key: "x"}) is None


def test_kinds_read_from_the_arn():
    assert kind_of("arn:aws:ec2:us-east-1:1:instance/i-1") == "ec2 instance"
    assert kind_of("arn:aws:lambda:us-east-1:1:function:api") == "lambda function"
    assert kind_of("arn:aws:s3:::bucket") == "s3 bucket"
    assert kind_of("arn:aws:sqs:us-east-1:1:queue") == "sqs queue"
    assert kind_of("arn:aws:kms:us-east-1:1:alias") == "kms"
    assert kind_of("nonsense") == "resource"


def test_missing_permission_skips_the_check():
    outcome = run(CHECK, {"get_resources": denied("GetResources")})
    assert outcome.status == "skipped"
    assert outcome.missing_action == "tag:GetResources"
