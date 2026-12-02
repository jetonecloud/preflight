"""One admin, or too many."""

from __future__ import annotations

from botocore.exceptions import ClientError
from conftest import denied, findings, run

from preflight.core.findings import Confidence, Severity
from preflight.modules.bus_factor.admins import ADMINS_ONE_OR_MANY as CHECK


def account(users=(), groups=None, roles=(), passwords=None):
    """`passwords=None` means every user has one."""
    groups = groups or {}

    def entities(PolicyArn, EntityFilter):
        assert PolicyArn == "arn:aws:iam::aws:policy/AdministratorAccess"
        return {
            "User": {"PolicyUsers": [{"UserName": name} for name in users]},
            "Group": {"PolicyGroups": [{"GroupName": name} for name in groups]},
            "Role": {"PolicyRoles": [{"RoleName": name} for name in roles]},
        }[EntityFilter]

    def get_group(GroupName):
        return {"Users": [{"UserName": name} for name in groups[GroupName]]}

    def login_profile(UserName):
        if passwords is None or UserName in passwords:
            return {"LoginProfile": {"UserName": UserName}}
        raise ClientError({"Error": {"Code": "NoSuchEntity", "Message": "none"}}, "Get")

    return {
        "list_entities_for_policy": entities,
        "get_group": get_group,
        "get_login_profile": login_profile,
    }


def test_two_admins_is_fine():
    outcome = run(CHECK, account(users=("ana", "ben")))
    assert outcome.findings == ()
    assert outcome.examined == 2


def test_flags_a_lone_admin():
    (found,) = findings(CHECK, account(users=("ana",)))
    assert found.title == "One user can administer the account"
    assert found.level is Severity.MEDIUM
    assert found.confidence is Confidence.MEDIUM
    assert found.resource.id == "AdministratorAccess"
    assert found.resource.kind == "iam:policy"
    assert found.evidence[0] == (
        "IAM user ana is the only principal holding AdministratorAccess, directly."
    )
    assert not any("console password" in line for line in found.evidence)
    assert "by ana alone" in found.recommendation


def test_a_lone_admin_through_a_group():
    (found,) = findings(CHECK, account(groups={"admins": ["ana"]}))
    assert "through the admins group" in found.evidence[0]


def test_the_same_person_directly_and_through_a_group_is_one_person():
    (found,) = findings(CHECK, account(users=("ana",), groups={"admins": ["ana"]}))
    assert found.title == "One user can administer the account"
    assert "AdministratorAccess, directly and through the admins group." in found.evidence[0]


def test_a_lone_admin_with_only_keys_is_probably_a_pipeline():
    (found,) = findings(CHECK, account(users=("ci",), passwords=()))
    assert any("no console password" in line for line in found.evidence)


def test_a_role_holding_it_means_people_may_come_in_that_way():
    sso = "AWSReservedSSO_AdministratorAccess_0123456789abcdef"
    assert findings(CHECK, account(users=("ana",), roles=(sso,))) == ()
    assert findings(CHECK, account(users=("ana",), roles=("BreakGlass",))) == ()


def test_nobody_holding_it_isnt_reported():
    """Admin rights probably come from a policy of their own, which we can't judge."""
    assert findings(CHECK, account()) == ()


def test_flags_too_many_admins():
    team = tuple(f"dev-{n}" for n in range(4))
    (found,) = findings(CHECK, account(users=team, groups={"admins": ["ana", "ben", "cy"]}))
    assert found.title == "7 users can administer the account"
    assert found.level is Severity.LOW
    assert found.confidence is Confidence.HIGH
    assert found.evidence[0].startswith("7 IAM users hold AdministratorAccess: ana, ben, cy,")
    assert found.evidence[0].endswith("and 2 more.")
    assert "Granted through admins as well as directly to users." in found.evidence


def test_five_admins_is_not_too_many():
    assert findings(CHECK, account(users=tuple("abcde"))) == ()


def test_missing_permission_skips_the_check():
    outcome = run(CHECK, {"list_entities_for_policy": denied("ListEntitiesForPolicy")})
    assert outcome.status == "skipped"
    assert outcome.missing_action == "iam:ListEntitiesForPolicy"
