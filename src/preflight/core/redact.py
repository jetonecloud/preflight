"""Taking the account out of a report, so it can leave the room.

A Preflight report is written to be shared - with a co-founder, a board, a
contractor, whoever is going to approve the work. Sometimes the findings are
the point and the identifiers aren't, and a report full of real instance IDs
and an account number is awkward to paste into a thread.

`--redact` replaces every identifier with a stable pseudonym: the same volume
is `vol-1` everywhere in the report, so the document still reads as a document
and the numbers still add up - you just can't tell whose account it is. The
dollar figures, severities and reasoning are untouched, because those are the
part worth reading.

Redaction is not a security boundary. It's a courtesy to the reader, and a
report is only ever as redacted as the strings the checks put in it.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

#: Twelve digits in a row is an AWS account ID anywhere it appears.
ACCOUNT_ID = re.compile(r"\b\d{12}\b")

#: Resource IDs AWS hands out, which all share the `prefix-hex` shape.
RESOURCE_ID = re.compile(
    r"\b(i|vol|snap|ami|eni|nat|subnet|vpc|sg|eipalloc|igw|rtb|acl|fl)-[0-9a-f]{8,17}\b"
)

#: Dotted quads. Over-matches version numbers in theory; in practice the only
#: four-part dotted numbers in a cost report are addresses.
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

#: Email addresses: the usual Identity Center username, and the usual way a
#: tag names an owner - so they're who a report about people is full of.
EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

#: A profile named on a command line. Free text, up to the next option.
PROFILE_OPTION = re.compile(r"(--profile) .+?(?= --|$)")

#: Findings filed under a word rather than a name somebody chose: the root
#: user, AWS's own admin policy, a region, the account as a whole. There's
#: nothing in the word to hide, and swapping it for a pseudonym rewrites
#: every sentence that happens to use it.
PUBLIC_KINDS = frozenset(
    {
        "account:changes",
        "account:resources",
        "cloudtrail:region",
        "iam:policy",
        "iam:root-user",
    }
)

ACCOUNT_PLACEHOLDER = "<account>"
IP_PLACEHOLDER = "<ip>"


class Redactor:
    """Replaces identifiers with stable pseudonyms, or does nothing.

    One instance per report. The pseudonym registry lives on it, which is what
    makes `vol-1` mean the same volume in the headline, the evidence and the
    appendix.
    """

    def __init__(
        self,
        active: bool = False,
        *,
        account_id: str | None = None,
        placeholder: str = ACCOUNT_PLACEHOLDER,
    ) -> None:
        self.active = active
        self._account_id = account_id
        #: What this account is called. Several accounts redacted together
        #: each need their own, or the reader can't tell them apart.
        self._placeholder = placeholder
        self._aliases: dict[str, str] = {}
        self._counts: dict[str, int] = {}
        #: Every ID in the table as one pattern, rebuilt when the table grows.
        self._known: re.Pattern[str] | None = None

    # --- the pieces of a finding -----------------------------------------

    def learn(self, resources: Iterable[tuple[str, str]]) -> None:
        """Give every `(id, kind)` its pseudonym before any text is scrubbed.

        A bucket or a database is called whatever somebody called it, so the
        only way to spot its name in a sentence is to know it already. One
        finding's evidence can name a resource whose own finding comes later.
        """
        for value, kind in resources:
            self.identifier(value, kind)

    def identifier(self, value: str, kind: str = "resource") -> str:
        """A stable pseudonym for one resource ID."""
        if not self.active or not value:
            return value
        if value == self._account_id:
            return self._placeholder
        if kind in PUBLIC_KINDS:
            return value
        if value not in self._aliases:
            prefix = _prefix_for(value, kind)
            self._counts[prefix] = self._counts.get(prefix, 0) + 1
            self._aliases[value] = f"{prefix}-{self._counts[prefix]}"
            self._known = None
        return self._aliases[value]

    def name(self, value: str | None) -> str | None:
        """Resource names are free text and frequently the most revealing part."""
        return None if self.active else value

    def account(self, value: str) -> str:
        return self._placeholder if self.active else value

    def command(self, value: str) -> str:
        """A command line, without the profile: people name those after accounts."""
        if not self.active:
            return value
        return self.text(PROFILE_OPTION.sub(r"\1 <redacted>", value))

    def text(self, value: str) -> str:
        """Scrub a sentence: IDs we've already seen, account numbers, addresses.

        Email addresses get a pseudonym like any identifier - `person-1` - so
        a report that says one person made most of the changes still says
        which of its people that was.

        A resource mentioned in someone else's evidence gets the pseudonym it
        has in its own finding, provided `learn` has been told about it.
        """
        if not self.active or not value:
            return value
        # Whole addresses first: a user called `ana` is also the start of
        # ana@example.com, and replacing that much would leave the domain.
        scrubbed = EMAIL.sub(lambda match: self.identifier(match.group(0), "person"), value)
        if self._aliases:
            scrubbed = self._pattern().sub(lambda match: self._aliases[match.group(0)], scrubbed)
        scrubbed = RESOURCE_ID.sub(lambda match: self.identifier(match.group(0)), scrubbed)
        if self._account_id:
            scrubbed = scrubbed.replace(self._account_id, self._placeholder)
        scrubbed = ACCOUNT_ID.sub(ACCOUNT_PLACEHOLDER, scrubbed)
        return IPV4.sub(IP_PLACEHOLDER, scrubbed)

    def _pattern(self) -> re.Pattern[str]:
        """Every known ID, in one pass and longest first.

        One pass, so a pseudonym is never mistaken for a name and replaced
        again. Longest first, so `prod-api` isn't read as `prod`. And not in
        the middle of a word, so a user called `sam` leaves "same" alone.
        """
        if self._known is None:
            names = "|".join(re.escape(name) for name in sorted(self._aliases, key=len)[::-1])
            self._known = re.compile(rf"(?<![A-Za-z0-9])(?:{names})(?![A-Za-z0-9])")
        return self._known

    def arn(self, value: str | None) -> str | None:
        """ARNs carry the account and often a human-chosen name. Drop them."""
        return None if self.active else value


def _prefix_for(value: str, kind: str) -> str:
    """`vol-0abc...` keeps `vol`; a database called `prod-api` becomes `rds-instance`.

    Falling back to the resource kind rather than something generic keeps the
    pseudonyms readable - a redacted report where everything is `resource-7`
    is technically redacted and useless to read.
    """
    if RESOURCE_ID.fullmatch(value):
        return value.split("-", 1)[0]
    return kind.replace(":", "-") or "resource"
