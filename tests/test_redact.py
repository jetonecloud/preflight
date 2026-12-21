"""What `--redact` takes out of a sentence."""

from __future__ import annotations

from preflight.core.redact import Redactor


def test_email_addresses_become_stable_pseudonyms():
    redactor = Redactor(True, account_id="123456789012")
    first = redactor.text("ana@example.com made 40 changes; ben.o@example.co.uk made 2.")
    assert first == "person-1 made 40 changes; person-2 made 2."
    assert redactor.text("Someone other than ana@example.com.") == "Someone other than person-1."


def test_account_ids_and_resource_ids_still_go():
    redactor = Redactor(True, account_id="123456789012")
    assert redactor.text("vol-0abc12345 in 123456789012 at 10.0.0.1") == (
        "vol-1 in <account> at <ip>"
    )


def test_an_inactive_redactor_leaves_everything():
    assert Redactor(False).text("ana@example.com") == "ana@example.com"


def test_a_profile_is_taken_out_of_the_command():
    redactor = Redactor(True)
    command = "preflight scan --modules cost --profile acme prod --region us-east-1"
    assert redactor.command(command) == (
        "preflight scan --modules cost --profile <redacted> --region us-east-1"
    )
    assert redactor.command("preflight scan --profile acme").endswith("--profile <redacted>")
    assert Redactor(False).command(command) == command


def test_a_name_is_known_before_its_own_finding_comes_up():
    redactor = Redactor(True)
    redactor.learn([("orders", "s3:bucket"), ("orders-db", "rds:db")])
    assert redactor.text("orders-db writes to orders.") == "rds-db-1 writes to s3-bucket-1."


def test_a_name_that_is_part_of_a_word_leaves_the_word_alone():
    redactor = Redactor(True)
    redactor.learn([("sam", "iam:user")])
    assert redactor.text("sam has the same key.") == "iam-user-1 has the same key."
    assert redactor.text("sam-laptop, role/sam") == "iam-user-1-laptop, role/iam-user-1"


def test_a_pseudonym_is_not_replaced_again():
    redactor = Redactor(True)
    redactor.learn([("orders", "rds:db"), ("db", "s3:bucket")])
    assert redactor.text("orders and db") == "rds-db-1 and s3-bucket-1"


def test_a_user_named_like_their_address_does_not_leave_the_domain():
    redactor = Redactor(True)
    redactor.learn([("ana", "iam:user")])
    assert redactor.text("ana is ana@example.com") == "iam-user-1 is person-1"


def test_words_aws_chose_are_not_names():
    redactor = Redactor(True, account_id="123456789012")
    assert redactor.identifier("root", "iam:root-user") == "root"
    assert redactor.identifier("account", "account:changes") == "account"
    assert redactor.identifier("eu-west-1", "cloudtrail:region") == "eu-west-1"
    assert redactor.identifier("123456789012", "cloudtrail:account") == "<account>"
    assert redactor.text("Root signs in to the account.") == "Root signs in to the account."
