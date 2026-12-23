"""When AWS retires each Lambda runtime.

The one lifecycle here AWS publishes as a web page and not an API, so it's a
table, copied from

- https://docs.aws.amazon.com/lambda/latest/dg/lambda-runtimes.html
- https://docs.aws.amazon.com/lambda/latest/dg/runtime-support-policy.html

AWS does move these dates, nearly always later. A runtime that isn't in the
table is newer than it, and is left alone. A test holds the table to every
runtime botocore knows, so a new one can't be missed for long.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, date, datetime

#: When the table was last checked against those pages. Bump it in the same
#: commit that changes a date, and nowhere else.
RUNTIMES_REVIEWED = "2026-12"


@dataclass(frozen=True)
class Runtime:
    """The three dates that matter to a function that already exists."""

    #: What people call it.
    name: str
    #: From here: no security patches, no support.
    deprecated: date
    #: From here: its code and configuration can't be changed.
    updates_blocked: date
    #: What to move to. The same language where Lambda still has it.
    successor: str

    @property
    def deprecated_at(self) -> datetime:
        return _midnight(self.deprecated)

    @property
    def updates_blocked_at(self) -> datetime:
        return _midnight(self.updates_blocked)


def _midnight(on: date) -> datetime:
    return datetime(on.year, on.month, on.day, tzinfo=UTC)


#: AWS retires the last of the Amazon Linux 1 and 2 runtimes together.
_BLOCKED_TOGETHER = date(2027, 8, 31)
#: The date most of the current Amazon Linux 2023 ones share.
_AL2023 = (date(2029, 6, 30), date(2029, 8, 31))

RUNTIMES: Mapping[str, Runtime] = {
    # --- Node.js ---
    "nodejs26.x": Runtime("Node.js 26", date(2029, 4, 30), date(2029, 7, 1), "nodejs26.x"),
    "nodejs24.x": Runtime("Node.js 24", date(2028, 4, 30), date(2028, 7, 1), "nodejs26.x"),
    "nodejs22.x": Runtime("Node.js 22", date(2027, 5, 30), _BLOCKED_TOGETHER, "nodejs24.x"),
    "nodejs20.x": Runtime("Node.js 20", date(2026, 4, 30), _BLOCKED_TOGETHER, "nodejs24.x"),
    "nodejs18.x": Runtime("Node.js 18", date(2025, 9, 1), _BLOCKED_TOGETHER, "nodejs24.x"),
    "nodejs16.x": Runtime("Node.js 16", date(2024, 6, 12), _BLOCKED_TOGETHER, "nodejs24.x"),
    "nodejs14.x": Runtime("Node.js 14", date(2023, 12, 4), _BLOCKED_TOGETHER, "nodejs24.x"),
    "nodejs12.x": Runtime("Node.js 12", date(2023, 3, 31), date(2023, 4, 30), "nodejs24.x"),
    "nodejs10.x": Runtime("Node.js 10", date(2021, 7, 30), date(2022, 2, 14), "nodejs24.x"),
    "nodejs8.10": Runtime("Node.js 8.10", date(2020, 3, 6), date(2020, 3, 6), "nodejs24.x"),
    "nodejs6.10": Runtime("Node.js 6.10", date(2019, 8, 12), date(2019, 8, 12), "nodejs24.x"),
    "nodejs4.3": Runtime("Node.js 4.3", date(2020, 3, 5), date(2020, 3, 5), "nodejs24.x"),
    "nodejs4.3-edge": Runtime(
        "Node.js 4.3 edge", date(2020, 3, 5), date(2019, 4, 30), "nodejs24.x"
    ),
    "nodejs": Runtime("Node.js 0.10", date(2016, 8, 30), date(2016, 10, 31), "nodejs24.x"),
    # --- Python ---
    "python3.15": Runtime("Python 3.15", *_AL2023, "python3.15"),
    "python3.14": Runtime("Python 3.14", *_AL2023, "python3.15"),
    "python3.13": Runtime("Python 3.13", *_AL2023, "python3.14"),
    "python3.12": Runtime("Python 3.12", date(2028, 10, 31), date(2029, 1, 10), "python3.14"),
    "python3.11": Runtime("Python 3.11", date(2027, 6, 30), _BLOCKED_TOGETHER, "python3.14"),
    "python3.10": Runtime("Python 3.10", date(2026, 10, 31), _BLOCKED_TOGETHER, "python3.14"),
    "python3.9": Runtime("Python 3.9", date(2025, 12, 15), _BLOCKED_TOGETHER, "python3.14"),
    "python3.8": Runtime("Python 3.8", date(2024, 10, 14), _BLOCKED_TOGETHER, "python3.14"),
    "python3.7": Runtime("Python 3.7", date(2023, 12, 4), _BLOCKED_TOGETHER, "python3.14"),
    "python3.6": Runtime("Python 3.6", date(2022, 7, 18), date(2022, 8, 29), "python3.14"),
    "python2.7": Runtime("Python 2.7", date(2021, 7, 15), date(2022, 5, 30), "python3.14"),
    # --- Java: the older three carry on, on a newer Amazon Linux ---
    "java25": Runtime("Java 25", *_AL2023, "java25"),
    "java21": Runtime("Java 21", *_AL2023, "java25"),
    "java17.al2023": Runtime("Java 17", *_AL2023, "java25"),
    "java11.al2023": Runtime("Java 11", *_AL2023, "java25"),
    "java8.al2023": Runtime("Java 8", *_AL2023, "java25"),
    "java17": Runtime(
        "Java 17 on Amazon Linux 2", date(2027, 6, 30), _BLOCKED_TOGETHER, "java17.al2023"
    ),
    "java11": Runtime(
        "Java 11 on Amazon Linux 2", date(2027, 6, 30), _BLOCKED_TOGETHER, "java11.al2023"
    ),
    "java8.al2": Runtime(
        "Java 8 on Amazon Linux 2", date(2027, 6, 30), _BLOCKED_TOGETHER, "java8.al2023"
    ),
    "java8": Runtime(
        "Java 8 on Amazon Linux 1", date(2024, 1, 8), _BLOCKED_TOGETHER, "java8.al2023"
    ),
    # --- .NET ---
    "dotnet10": Runtime(".NET 10", date(2028, 11, 14), date(2029, 1, 15), "dotnet10"),
    "dotnet8": Runtime(".NET 8", date(2026, 11, 10), _BLOCKED_TOGETHER, "dotnet10"),
    "dotnet6": Runtime(".NET 6", date(2024, 12, 20), _BLOCKED_TOGETHER, "dotnet10"),
    "dotnetcore3.1": Runtime(".NET Core 3.1", date(2023, 4, 3), date(2023, 5, 3), "dotnet10"),
    "dotnetcore2.1": Runtime(".NET Core 2.1", date(2022, 1, 5), date(2022, 4, 13), "dotnet10"),
    "dotnetcore2.0": Runtime(".NET Core 2.0", date(2019, 5, 30), date(2019, 5, 30), "dotnet10"),
    "dotnetcore1.0": Runtime(".NET Core 1.0", date(2019, 6, 27), date(2019, 7, 30), "dotnet10"),
    # --- Ruby ---
    "ruby4.0": Runtime("Ruby 4.0", date(2029, 3, 31), date(2029, 5, 31), "ruby4.0"),
    "ruby3.4": Runtime("Ruby 3.4", date(2028, 3, 31), date(2028, 5, 31), "ruby4.0"),
    "ruby3.3": Runtime("Ruby 3.3", date(2027, 3, 31), _BLOCKED_TOGETHER, "ruby3.4"),
    "ruby3.2": Runtime("Ruby 3.2", date(2026, 3, 31), _BLOCKED_TOGETHER, "ruby3.4"),
    "ruby2.7": Runtime("Ruby 2.7", date(2023, 12, 7), _BLOCKED_TOGETHER, "ruby3.4"),
    "ruby2.5": Runtime("Ruby 2.5", date(2021, 7, 30), date(2022, 3, 31), "ruby3.4"),
    # --- Bring your own: Go, Rust and custom runtimes ---
    "provided.al2023": Runtime("Custom runtime on Amazon Linux 2023", *_AL2023, "provided.al2023"),
    "provided.al2": Runtime(
        "Custom runtime on Amazon Linux 2",
        date(2026, 7, 31),
        _BLOCKED_TOGETHER,
        "provided.al2023",
    ),
    "provided": Runtime(
        "Custom runtime on Amazon Linux 1",
        date(2024, 1, 8),
        _BLOCKED_TOGETHER,
        "provided.al2023",
    ),
    "go1.x": Runtime("Go 1.x", date(2024, 1, 8), _BLOCKED_TOGETHER, "provided.al2023"),
}
