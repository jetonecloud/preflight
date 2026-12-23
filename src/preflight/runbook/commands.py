"""One AWS CLI command, as text that's safe to paste into a shell.

A command is kept as the API call it makes - service, operation, parameters -
and only turned into text at the end. That way a test can hold every command
Preflight writes to AWS's own model of the call, and quoting happens in one
place.

It has to, because the parameters aren't ours. An alarm is called whatever
somebody called it, and that name ends up on a command line run by someone
with permission to delete things. The shell is the obvious half of that. The
other half is the CLI itself, which reads a value starting with `-` as an
option, and one starting with `file://` as the name of a file to open.
"""

from __future__ import annotations

import json
import re
import shlex
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

#: Where a command stops fitting on a line and gets one option to a line.
WIDTH = 88

#: What the AWS CLI replaces with the contents of a file or a web page.
_LOADED = re.compile(r"(?:fileb?|https?)://", re.IGNORECASE)


class UnsafeValue(ValueError):
    """A value with no spelling that is sure to mean only itself."""


class Fill(str):
    """Something only the reader knows, shown as `<smaller-type>`.

    Quoted like any other value, so a command pasted without filling it in
    sends AWS the brackets rather than redirecting a file.
    """

    def __new__(cls, what: str) -> Fill:
        return super().__new__(cls, f"<{what}>")


@dataclass(frozen=True)
class Command:
    """An API call, or a wait for one to have finished."""

    #: The CLI's name for the service: `ec2`, `s3api`, `elbv2`.
    service: str
    #: The API operation, `DeleteVolume` - or a waiter, `volume_available`.
    operation: str
    params: Mapping[str, Any] = field(default_factory=dict)
    region: str | None = None
    #: Which part of the answer to show, as JMESPath.
    query: str | None = None
    wait: bool = False
    #: Options the CLI has and the API doesn't, by their name on the command
    #: line: `max-items`, or `port` for a security group rule.
    extra: Mapping[str, Any] = field(default_factory=dict)

    @property
    def read_only(self) -> bool:
        return self.wait or self.operation.startswith(("Get", "List", "Describe"))

    @property
    def fills(self) -> tuple[str, ...]:
        """What has to be filled in before it can be run, in order."""
        found: dict[str, None] = {}

        def visit(value: Any) -> None:
            if isinstance(value, Fill):
                found[str(value)] = None
            elif isinstance(value, Mapping):
                for inner in value.values():
                    visit(inner)
            elif isinstance(value, (list, tuple)):
                for inner in value:
                    visit(inner)

        visit([*self.params.values(), *self.extra.values(), self.region])
        return tuple(found)

    def __str__(self) -> str:
        """The command line. Raises `UnsafeValue` rather than write a doubtful one."""
        from botocore import xform_name

        head = ["aws", self.service]
        if self.wait:
            head += ["wait", self.operation.replace("_", "-")]
        else:
            head.append(xform_name(self.operation, "-"))
        options = [_option(xform_name(name, "-"), value) for name, value in self.params.items()]
        options += [_option(name, value) for name, value in self.extra.items()]
        if self.region:
            options.append(_option("region", self.region))
        if self.query:
            options.append(_option("query", self.query))
        line = " ".join([*head, *options])
        if len(line) <= WIDTH:
            return line
        return " \\\n  ".join([" ".join(head), *options])


def _option(name: str, value: Any) -> str:
    if value is True:
        return f"--{name}"
    if value is False:
        return f"--no-{name}"
    if isinstance(value, (list, tuple)):
        plain = all(isinstance(item, str) and item[:1] not in ("-", "[", "{", "") for item in value)
        if plain and value:
            return f"--{name} " + " ".join(_word(item) for item in value)
        return f"--{name} {_word(_json(value))}"
    if isinstance(value, Mapping):
        return f"--{name} {_word(_json(value))}"
    word = _word(str(value))
    # `--name -x` is two options. `--name=-x` is one with a value.
    return f"--{name}={word}" if str(value).startswith("-") else f"--{name} {word}"


def _json(value: Any) -> str:
    def check(inner: Any) -> None:
        if isinstance(inner, Mapping):
            for item in inner.values():
                check(item)
        elif isinstance(inner, (list, tuple)):
            for item in inner:
                check(item)
        elif isinstance(inner, str):
            _refuse_unprintable(inner)

    check(value)
    return json.dumps(value, ensure_ascii=False)


def _word(value: str) -> str:
    _refuse_unprintable(value)
    if _LOADED.match(value):
        raise UnsafeValue("the AWS CLI would open it as a file or a web page")
    return shlex.quote(value)


def _refuse_unprintable(value: str) -> None:
    """Newlines, escapes, and characters that make text read as something else."""
    if not value.isprintable():
        raise UnsafeValue("it has characters in it that don't print")
