"""What every bus-factor check shares."""

from __future__ import annotations

from collections.abc import Sequence

from preflight.core.scan import ScanContext

MODULE = "bus-factor"

#: These checks are about the account, not about a region or a resource in
#: one. Findings say so rather than pretend.
GLOBAL = "global"

#: The resource every account-wide finding hangs off, so its ID - and so the
#: finding's ID - is the same scan after scan.
ACCOUNT = "account"


def listing(names: Sequence[str], limit: int = 3) -> str:
    """`a, b, c and 2 more` - enough to recognise, short enough to read."""
    shown = list(names[:limit])
    rest = len(names) - len(shown)
    if rest > 0:
        return f"{', '.join(shown)} and {rest} more"
    if len(shown) > 1:
        return f"{', '.join(shown[:-1])} and {shown[-1]}"
    return shown[0] if shown else ""


def plural(count: int, word: str, words: str | None = None) -> str:
    """`1 change`, `3 changes`."""
    return f"{count:,} {word if count == 1 else (words or word + 's')}"


def has_password(ctx: ScanContext, user: str) -> bool:
    """Whether an IAM user can sign in to the console - the mark of a person.

    IAM answers `NoSuchEntity` for a user with keys and no password.
    """
    from preflight.core import aws

    try:
        ctx.call("iam:GetLoginProfile", UserName=user)
    except aws.NotFound:
        return False
    return True
