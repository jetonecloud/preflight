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
