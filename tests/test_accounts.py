"""The accounts file: what it may say, and what it's refused for.

A mistake here means scanning the wrong place or counting one account twice,
so most of these are about stopping rather than guessing.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from preflight.core.accounts import AccountsError, load, parse

PROD = "arn:aws:iam::111111111111:role/PreflightReadOnlyRole"


def read(text):
    return parse(text, "accounts.toml", directory=Path("/work"))


def test_entries_come_back_in_the_order_they_are_written():
    production, staging = read(
        f"""
        [[account]]
        name = "production"
        role_arn = "{PROD}"
        external_id = "abc123"
        regions = ["us-east-1", "eu-west-1", "us-east-1"]
        accept_file = "production.toml"

        [[account]]
        name = "staging"
        profile = "acme-staging"
        """
    )
    assert production.name == "production"
    assert production.role_arn == PROD
    assert production.external_id == "abc123"
    assert production.regions == ("us-east-1", "eu-west-1")
    assert production.accept_file == Path("/work/production.toml")
    assert staging.profile == "acme-staging"
    assert staging.regions == ()
    assert staging.accept_file is None


def test_other_partitions_have_role_arns_too():
    arn = PROD.replace("arn:aws:", "arn:aws-us-gov:")
    assert read(f'[[account]]\nname = "gov"\nrole_arn = "{arn}"')[0].role_arn == arn


@pytest.mark.parametrize(
    "text, message",
    [
        ("", "doesn't list any accounts"),
        ("[[account]", "isn't valid TOML"),
        ('[account]\nname = "a"', "something other than a list"),
        ('[[accounts]]\nname = "a"', "something other than [[account]] entries"),
        ('[[account]]\nprofile = "a"', "Entry 1 in accounts.toml has no name"),
        ('[[account]]\nname = "a"', "doesn't say how to get into"),
        ('[[account]]\nname = " "\nprofile = "a"', "name that isn't text"),
        ('[[account]]\nname = "a"\nprofile = 3', "profile that isn't text"),
        ('[[account]]\nname = "a"\nprofile = "a"\nregoins = []', "doesn't know ('regoins')"),
        ('[[account]]\nname = "a"\nprofile = "a"\nregions = []', "aren't a list of region names"),
        ('[[account]]\nname = "a"\nprofile = "a"\nregions = "x"', "aren't a list of region names"),
        ('[[account]]\nname = "a"\nprofile = "a"\nexternal_id = "x"', "no role_arn"),
        ('[[account]]\nname = "a"\nrole_arn = "PreflightReadOnlyRole"', "isn't a role's ARN"),
    ],
)
def test_what_cannot_be_meant_is_refused(text, message):
    with pytest.raises(AccountsError) as caught:
        read(text)
    assert message in caught.value.message


def test_two_accounts_cannot_share_a_name():
    with pytest.raises(AccountsError, match="two accounts called 'Prod'"):
        read('[[account]]\nname="prod"\nprofile="a"\n[[account]]\nname="Prod"\nprofile="b"')


def test_one_role_listed_twice_is_one_account_counted_twice():
    entry = '[[account]]\nname = "{}"\nrole_arn = "' + PROD + '"\n'
    with pytest.raises(AccountsError, match="'a' and 'b' in accounts.toml have the same role_arn"):
        read(entry.format("a") + entry.format("b"))


def test_paths_are_relative_to_the_file_rather_than_to_you(tmp_path):
    path = tmp_path / "accounts.toml"
    path.write_text('[[account]]\nname="a"\nprofile="a"\naccept_file="a.toml"', encoding="utf-8")
    assert load(path)[0].accept_file == tmp_path / "a.toml"


def test_a_file_that_is_not_there_says_so(tmp_path):
    with pytest.raises(AccountsError, match="Couldn't read"):
        load(tmp_path / "missing.toml")
