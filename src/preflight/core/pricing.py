"""What AWS charges, so a finding can say what it's worth.

Two sources, in this order:

1. **The table below.** Per-unit list prices for the handful of things the
   cost checks care about. Hard-coded on purpose: it needs no permissions, no
   network, and no waiting, and it's auditable in one screen.
2. **`pricing:GetProducts`.** Only for on-demand instance rates, EC2's and RDS's, where a
   table of every instance type in every region isn't something you'd want to
   read or maintain. There's a small fallback table for the common families,
   and a finding that can't be priced says so rather than guessing.

Everything in the table is a **us-east-1** list price. That's deliberate:
us-east-1 is at or near the cheapest for all of these, so pricing a volume in
eu-west-2 at us-east-1 rates understates the saving rather than inflating it.
Estimates are supposed to be the number you'd be comfortable defending on a
call, not the biggest one we can justify.

Prices exclude tax, Savings Plans, Reserved Instances, private pricing and
EDP discounts - which, again, makes the estimates conservative for anyone who
has them. The report says so.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from preflight.core.findings import HOURS_PER_MONTH

#: When the table below was last checked against AWS's public pricing pages.
#: Bump it in the same commit that changes a number, and nowhere else.
PRICES_REVIEWED = "2026-10"

#: Shown under every figure derived from the table.
LIST_PRICE_NOTE = f"us-east-1 list price, reviewed {PRICES_REVIEWED}"


@dataclass(frozen=True)
class Price:
    """A unit price, and enough context to check it by hand."""

    amount: float
    unit: str
    note: str = LIST_PRICE_NOTE

    def monthly(self, quantity: float = 1.0) -> float:
        """What `quantity` of this costs for a month."""
        per_month = self.amount * (HOURS_PER_MONTH if self.unit == "hour" else 1.0)
        return per_month * quantity

    def describe(self, quantity: float, what: str) -> str:
        """The derivation line a finding shows under its dollar figure."""
        if self.unit == "hour":
            rate = f"${self.amount:,.3f}/hour x {HOURS_PER_MONTH} hours"
        else:
            rate = f"${self.amount:,.4f}/{self.unit}".rstrip("0").rstrip(".")
        amount = f"{quantity:,.0f}" if quantity != 1 else ""
        lead = f"{amount} {what}".strip()
        return f"{lead} at {rate} ({self.note})."


# --- EBS ------------------------------------------------------------------
# https://aws.amazon.com/ebs/pricing/

EBS_GB_MONTH: Mapping[str, Price] = {
    "gp3": Price(0.080, "GB-month"),
    "gp2": Price(0.100, "GB-month"),
    "io1": Price(0.125, "GB-month"),
    "io2": Price(0.125, "GB-month"),
    "st1": Price(0.045, "GB-month"),
    "sc1": Price(0.015, "GB-month"),
    "standard": Price(0.050, "GB-month"),
}

#: Reviewed apart from the rest of the table, against AWS's published price list.
_REVIEWED_2027_01 = "us-east-1 list price, reviewed 2027-01"

#: gp3 comes with this much, whatever its size. More is charged for.
GP3_IOPS = 3_000
GP3_THROUGHPUT = 125

#: Each IOPS, and each MiB/s, provisioned past what's included.
GP3_IOPS_MONTH = Price(0.005, "IOPS-month", _REVIEWED_2027_01)
GP3_THROUGHPUT_MONTH = Price(0.040, "MiBps-month", _REVIEWED_2027_01)

#: Volume types we don't know: priced as the cheapest one we do, so an
#: unfamiliar type can never inflate an estimate.
EBS_FALLBACK = Price(0.015, "GB-month", f"{LIST_PRICE_NOTE}, cheapest EBS tier")

#: Standard-tier EBS snapshot storage. Snapshots are incremental, so this is
#: an upper bound applied to the volume size - see `snapshot_monthly`.
SNAPSHOT_GB_MONTH = Price(0.050, "GB-month")

#: How much of a snapshot's nominal volume size we assume is actually billed.
#: Snapshots only store changed blocks, and a 100 GB volume rarely means 100
#: GB of snapshot. A third is a guess, but it's a guess in the user's favour.
SNAPSHOT_FILL_RATIO = 0.33


# --- Network --------------------------------------------------------------
# https://aws.amazon.com/vpc/pricing/ and https://aws.amazon.com/ec2/pricing/

#: Every public IPv4 address is charged by the hour, attached or not.
PUBLIC_IPV4_HOUR = Price(0.005, "hour")

#: NAT gateway, per hour. Data processing is extra and not counted here.
NAT_GATEWAY_HOUR = Price(0.045, "hour")

#: Load balancers, per hour. LCU/capacity-unit charges are extra and not
#: counted here, which is the right call for a balancer we think is idle.
LOAD_BALANCER_HOUR: Mapping[str, Price] = {
    "application": Price(0.0225, "hour"),
    "network": Price(0.0225, "hour"),
    "gateway": Price(0.0125, "hour"),
    "classic": Price(0.025, "hour"),
}


# --- CloudWatch Logs ------------------------------------------------------
# https://aws.amazon.com/cloudwatch/pricing/

#: Archived log storage (Standard class), per GB-month of compressed data.
#: Ingestion is billed separately and isn't something retention changes.
LOGS_STORAGE_GB_MONTH = Price(0.030, "GB-month")


# --- RDS ------------------------------------------------------------------
# https://aws.amazon.com/rds/pricing/

RDS_STORAGE_GB_MONTH: Mapping[str, Price] = {
    "gp2": Price(0.115, "GB-month"),
    "gp3": Price(0.115, "GB-month"),
    "io1": Price(0.125, "GB-month"),
    "io2": Price(0.125, "GB-month"),
    "standard": Price(0.100, "GB-month"),
    "magnetic": Price(0.100, "GB-month"),
}

RDS_STORAGE_FALLBACK = Price(0.100, "GB-month", f"{LIST_PRICE_NOTE}, cheapest RDS storage tier")

#: Manual RDS snapshot storage beyond the free allowance.
RDS_SNAPSHOT_GB_MONTH = Price(0.095, "GB-month")


#: On-demand rates for one instance, by the engines priced alike: what's
#: used when `pricing:GetProducts` isn't available. PostgreSQL costs a little
#: more than MySQL and MariaDB in some families and the same in others.
#: Licensed engines aren't here, since their price depends on the licence.
RDS_HOURLY_FALLBACK: Mapping[str, tuple[float, float]] = {
    # class: (mysql and mariadb, postgres)
    "db.t3.micro": (0.017, 0.018),
    "db.t3.small": (0.034, 0.036),
    "db.t3.medium": (0.068, 0.072),
    "db.t3.large": (0.136, 0.145),
    "db.t3.xlarge": (0.272, 0.290),
    "db.t3.2xlarge": (0.544, 0.579),
    "db.t4g.micro": (0.016, 0.016),
    "db.t4g.small": (0.032, 0.032),
    "db.t4g.medium": (0.065, 0.065),
    "db.t4g.large": (0.129, 0.129),
    "db.t4g.xlarge": (0.258, 0.258),
    "db.t4g.2xlarge": (0.517, 0.517),
    "db.m5.large": (0.171, 0.178),
    "db.m5.xlarge": (0.342, 0.356),
    "db.m5.2xlarge": (0.684, 0.712),
    "db.m6g.large": (0.152, 0.159),
    "db.m6g.xlarge": (0.304, 0.318),
    "db.m6g.2xlarge": (0.608, 0.636),
    "db.m6i.large": (0.171, 0.178),
    "db.m6i.xlarge": (0.342, 0.356),
    "db.m7g.large": (0.168, 0.168),
    "db.m7g.xlarge": (0.337, 0.337),
    "db.r5.large": (0.240, 0.250),
    "db.r5.xlarge": (0.480, 0.500),
    "db.r6g.large": (0.215, 0.225),
    "db.r6g.xlarge": (0.430, 0.450),
    "db.r6i.large": (0.240, 0.250),
    "db.r7g.large": (0.239, 0.239),
    "db.r7g.xlarge": (0.478, 0.478),
}

#: RDS's name for an engine, and the price list's. Only the ones whose price
#: is the whole price.
RDS_ENGINES: Mapping[str, str] = {
    "mysql": "MySQL",
    "mariadb": "MariaDB",
    "postgres": "PostgreSQL",
}


# --- Extended support -----------------------------------------------------
# https://aws.amazon.com/rds/postgresql/pricing/ and https://aws.amazon.com/eks/pricing/

#: Reviewed apart from the rest of the table, against AWS's published price list.
_EXTENDED_NOTE = "us-east-1 list price, reviewed 2026-12"

#: RDS Extended Support, per vCPU-hour, on top of the instance itself.
RDS_EXTENDED_VCPU_HOUR = Price(0.100, "hour", _EXTENDED_NOTE)

#: The third year costs double.
RDS_EXTENDED_VCPU_HOUR_YEAR_3 = Price(0.200, "hour", _EXTENDED_NOTE)

#: Except for these, whose third year costs the same as the first two.
RDS_EXTENDED_FLAT = frozenset({("aurora-mysql", "5.7")})

#: When the third year starts, in days since extended support did.
RDS_EXTENDED_YEAR_3_DAYS = 731

#: What a cluster on an EKS version in extended support pays on top of the
#: $0.10 an hour every cluster pays.
EKS_EXTENDED_CLUSTER_HOUR = Price(0.500, "hour", _EXTENDED_NOTE)

#: vCPUs in the sizes below `large`, where families differ. Nothing is
#: assumed about a family that isn't here.
_SMALL_VCPUS: Mapping[str, Mapping[str, int]] = {
    "t2": {"micro": 1, "small": 1, "medium": 2},
    "t3": {"micro": 2, "small": 2, "medium": 2},
    "t4g": {"micro": 2, "small": 2, "medium": 2},
}


def database_vcpus(instance_class: str) -> int | None:
    """`db.r6g.2xlarge` -> 8. `None` for a class whose size doesn't say.

    Aurora Serverless (`db.serverless`) is one of those: it's billed for the
    capacity it used, which its class knows nothing about.
    """
    parts = instance_class.split(".")
    if len(parts) != 3 or parts[0] != "db":
        return None
    _, family, size = parts
    if size in ("micro", "small", "medium"):
        return _SMALL_VCPUS.get(family, {}).get(size)
    if size == "large":
        return 2
    if size == "xlarge":
        return 4
    multiple = size.removesuffix("xlarge")
    return int(multiple) * 4 if multiple != size and multiple.isdigit() else None


def rds_extended_monthly(
    engine: str, major: str, vcpus: int, days_in: float = 0
) -> tuple[float, str]:
    """What extended support adds to a database's bill a month.

    `days_in` is how long the version has been in extended support, since
    the price doubles in the third year.
    """
    third_year = days_in >= RDS_EXTENDED_YEAR_3_DAYS and (engine, major) not in RDS_EXTENDED_FLAT
    price = RDS_EXTENDED_VCPU_HOUR_YEAR_3 if third_year else RDS_EXTENDED_VCPU_HOUR
    basis = (
        f"{vcpus:,} vCPU{'' if vcpus == 1 else 's'} at ${price.amount:.2f}/vCPU-hour x "
        f"{HOURS_PER_MONTH} hours ({price.note})."
    )
    return price.monthly(vcpus), basis


def eks_extended_monthly() -> tuple[float, str]:
    """What extended support adds to an EKS cluster's bill a month."""
    price = EKS_EXTENDED_CLUSTER_HOUR
    basis = (
        f"The ${price.amount:.2f}/hour extended support surcharge x {HOURS_PER_MONTH} hours "
        f"({price.note})."
    )
    return price.monthly(), basis


# --- EC2 on-demand --------------------------------------------------------

#: Linux/shared-tenancy on-demand rates for the types small teams actually
#: run, used when `pricing:GetProducts` isn't available or wasn't granted.
#: Anything outside this table falls through to the pricing API, and a type
#: neither source knows produces a finding with no dollar figure.
EC2_HOURLY_FALLBACK: Mapping[str, float] = {
    "t2.micro": 0.0116,
    "t2.small": 0.023,
    "t2.medium": 0.0464,
    "t2.large": 0.0928,
    "t2.xlarge": 0.1856,
    "t3.micro": 0.0104,
    "t3.small": 0.0208,
    "t3.medium": 0.0416,
    "t3.large": 0.0832,
    "t3.xlarge": 0.1664,
    "t3.2xlarge": 0.3328,
    "t3a.micro": 0.0094,
    "t3a.small": 0.0188,
    "t3a.medium": 0.0376,
    "t3a.large": 0.0752,
    "t3a.xlarge": 0.1504,
    "t4g.micro": 0.0084,
    "t4g.small": 0.0168,
    "t4g.medium": 0.0336,
    "t4g.large": 0.0672,
    "t4g.xlarge": 0.1344,
    "m5.large": 0.096,
    "m5.xlarge": 0.192,
    "m5.2xlarge": 0.384,
    "m5.4xlarge": 0.768,
    "m6i.large": 0.096,
    "m6i.xlarge": 0.192,
    "m6i.2xlarge": 0.384,
    "m6i.4xlarge": 0.768,
    "c5.large": 0.085,
    "c5.xlarge": 0.170,
    "c5.2xlarge": 0.340,
    "c5.4xlarge": 0.680,
    "c6i.large": 0.085,
    "c6i.xlarge": 0.170,
    "c6i.2xlarge": 0.340,
    "r5.large": 0.126,
    "r5.xlarge": 0.252,
    "r5.2xlarge": 0.504,
    "r6i.large": 0.126,
    "r6i.xlarge": 0.252,
    "r6i.2xlarge": 0.504,
}

#: Instance sizes in order, so "one size down" is a list index.
SIZE_LADDER: tuple[str, ...] = (
    "nano",
    "micro",
    "small",
    "medium",
    "large",
    "xlarge",
    "2xlarge",
    "3xlarge",
    "4xlarge",
    "6xlarge",
    "8xlarge",
    "9xlarge",
    "12xlarge",
    "16xlarge",
    "18xlarge",
    "24xlarge",
    "32xlarge",
    "48xlarge",
)


#: How many rungs down to consider before giving up. The ladder is shared by
#: every family, but no family has every rung - `c6i` skips 18xlarge, `c5`
#: skips 16xlarge - so the nearest smaller size is sometimes a type that
#: doesn't exist. Trying a couple more finds the real one; trying many would
#: start comparing an instance against something half its size.
SMALLER_STEPS = 3


def smaller_sizes(instance_type: str, limit: int = SMALLER_STEPS) -> list[str]:
    """Candidate sizes below this one, nearest first.

    Whether each candidate exists is settled by whether it can be priced,
    which is the only question that matters to a saving estimate.
    """
    family, _, size = instance_type.partition(".")
    if not family or size not in SIZE_LADDER:
        return []
    index = SIZE_LADDER.index(size)
    lower = SIZE_LADDER[max(index - limit, 0) : index]
    return [f"{family}.{rung}" for rung in reversed(lower)]


def one_size_down(instance_type: str) -> str | None:
    """`m5.xlarge` -> `m5.large`. `None` if it's already the smallest."""
    candidates = smaller_sizes(instance_type, limit=1)
    return candidates[0] if candidates else None


def ebs_monthly(volume_type: str, size_gb: float) -> tuple[float, str]:
    """What an EBS volume costs a month, and how that was worked out."""
    price = EBS_GB_MONTH.get(volume_type.lower(), EBS_FALLBACK)
    return price.monthly(size_gb), price.describe(size_gb, f"GB of {volume_type}")


def gp3_performance(size_gb: float) -> tuple[int, int]:
    """The IOPS and MiB/s a gp3 volume needs to match a gp2 one of this size.

    gp2 gives 3 IOPS a GB, bursting to 3,000, up to 16,000; and up to 128
    MiB/s at 170 GB or less, 250 above that. The 3 MiB/s between 128 and what
    gp3 includes isn't worth charging anyone for.
    """
    iops = min(max(round(size_gb * 3), GP3_IOPS), 16_000)
    return iops, 250 if size_gb > 170 else GP3_THROUGHPUT


def gp3_saving_monthly(size_gb: float) -> float:
    """What a gp2 volume would save a month as a gp3 one that's just as fast.

    Negative for some middling sizes, where the extra throughput costs more
    than the cheaper storage saves.
    """
    iops, throughput = gp3_performance(size_gb)
    extra = GP3_IOPS_MONTH.monthly(iops - GP3_IOPS) + GP3_THROUGHPUT_MONTH.monthly(
        throughput - GP3_THROUGHPUT
    )
    return EBS_GB_MONTH["gp2"].monthly(size_gb) - EBS_GB_MONTH["gp3"].monthly(size_gb) - extra


def snapshot_monthly(size_gb: float) -> tuple[float, str]:
    """What a snapshot costs a month, discounted for incremental storage."""
    billed = size_gb * SNAPSHOT_FILL_RATIO
    amount = SNAPSHOT_GB_MONTH.monthly(billed)
    basis = (
        f"{size_gb:,.0f} GB volume, charged incrementally: we assume "
        f"{SNAPSHOT_FILL_RATIO:.0%} of it ({billed:,.0f} GB) at "
        f"${SNAPSHOT_GB_MONTH.amount:.3f}/GB-month ({SNAPSHOT_GB_MONTH.note})."
    )
    return amount, basis


def rds_storage_monthly(storage_type: str, size_gb: float) -> tuple[float, str]:
    """What an RDS instance's allocated storage costs a month."""
    price = RDS_STORAGE_GB_MONTH.get(storage_type.lower(), RDS_STORAGE_FALLBACK)
    return price.monthly(size_gb), price.describe(size_gb, f"GB of RDS {storage_type} storage")


def log_storage_monthly(stored_gb: float) -> tuple[float, str]:
    """What a log group's stored data costs a month at the archive rate."""
    price = LOGS_STORAGE_GB_MONTH
    return price.monthly(stored_gb), price.describe(stored_gb, "GB of stored logs")


class PriceBook:
    """Instance prices, looked up once and remembered.

    Wraps `pricing:GetProducts` so the checks don't have to care whether the
    permission was granted, the call failed, or the answer came from the
    fallback table. `hourly()` returns `None` when nothing can price the type,
    and the caller drops the dollar figure rather than inventing one.
    """

    def __init__(self, client_factory: Any = None) -> None:
        self._client_factory = client_factory
        self._cache: dict[tuple[str, str], float | None] = {}
        self._databases: dict[tuple[str, str, str, bool], tuple[float, bool] | None] = {}
        self._api_failed = False
        self._api_used = False
        #: Set once if the pricing API was unreachable or not permitted, so
        #: the report can explain why some findings have no dollar figure.
        self.degraded_reason: str | None = None

    @property
    def used_api(self) -> bool:
        """Whether any figure in this scan came from the live pricing API."""
        return self._api_used

    def hourly(self, region: str, instance_type: str) -> float | None:
        """On-demand Linux rate for an instance type, or `None` if unknown."""
        key = (region, instance_type)
        if key not in self._cache:
            self._cache[key] = self._resolve(region, instance_type)
        return self._cache[key]

    def _resolve(self, region: str, instance_type: str) -> float | None:
        price = self._from_api(region, instance_type)
        if price is not None:
            return price
        return EC2_HOURLY_FALLBACK.get(instance_type)

    def database_hourly(
        self, region: str, instance_class: str, engine: str, *, multi_az: bool = False
    ) -> tuple[float, bool] | None:
        """On-demand rate for an RDS instance, and whether the API gave it.

        `None` for a class nothing can price, and for a licensed engine: SQL
        Server and Oracle cost what their edition and licence say, which a
        database's class doesn't.
        """
        if engine not in RDS_ENGINES:
            return None
        key = (region, instance_class, engine, multi_az)
        if key not in self._databases:
            self._databases[key] = self._resolve_database(*key)
        return self._databases[key]

    def _resolve_database(
        self, region: str, instance_class: str, engine: str, multi_az: bool
    ) -> tuple[float, bool] | None:
        price = self._ask(
            "AmazonRDS",
            ("instanceType", instance_class),
            ("regionCode", region),
            ("databaseEngine", RDS_ENGINES[engine]),
            ("deploymentOption", "Multi-AZ" if multi_az else "Single-AZ"),
        )
        if price is not None:
            return price, True
        known = RDS_HOURLY_FALLBACK.get(instance_class)
        if known is None:
            return None
        return known[engine == "postgres"] * (2 if multi_az else 1), False

    def _from_api(self, region: str, instance_type: str) -> float | None:
        price = self._ask(
            "AmazonEC2",
            ("instanceType", instance_type),
            ("regionCode", region),
            ("operatingSystem", "Linux"),
            ("tenancy", "Shared"),
            ("preInstalledSw", "NA"),
            ("capacitystatus", "Used"),
            ("licenseModel", "No License required"),
        )
        if price is not None:
            self._api_used = True
        return price

    def _ask(self, service: str, *filters: tuple[str, str]) -> float | None:
        """The cheapest on-demand rate the pricing API has for these filters."""
        client = self._pricing_client()
        if client is None:
            return None
        try:
            response = client.get_products(
                ServiceCode=service,
                MaxResults=10,
                Filters=[
                    {"Type": "TERM_MATCH", "Field": field, "Value": value}
                    for field, value in filters
                ],
            )
        except Exception as exc:  # noqa: BLE001 - any failure means "use the table"
            self._api_failed = True
            self.degraded_reason = _short_reason(exc)
            return None
        return _cheapest_on_demand(response.get("PriceList", ()))

    def _pricing_client(self) -> Any:
        """Ask the factory every time.

        The factory is the scan context, which re-checks that the running
        check declared `pricing:GetProducts` - so the price lookup can't be
        the one call that slips past the permission contract. Building the
        client itself is cheap; the session caches it.

        Deliberately not wrapped in a `try`: the factory refusing is a bug
        in the check's declaration, and swallowing it here would turn a
        loud, immediate failure into a silently missing dollar figure.
        """
        if self._api_failed or self._client_factory is None:
            return None
        return self._client_factory()


def _cheapest_on_demand(price_list: Any) -> float | None:
    """Pull the lowest USD on-demand rate out of a `GetProducts` response.

    The payload is a list of JSON *strings*, each a product with its terms
    nested several layers deep under opaque offer codes. Anything unexpected
    in there means no price rather than a wrong one.
    """
    rates: list[float] = []
    for entry in price_list:
        try:
            product = json.loads(entry) if isinstance(entry, str) else entry
            terms = product["terms"]["OnDemand"]
        except (KeyError, TypeError, ValueError):
            continue
        for term in terms.values():
            for dimension in term.get("priceDimensions", {}).values():
                if dimension.get("unit") not in ("Hrs", "Hours"):
                    continue
                raw = dimension.get("pricePerUnit", {}).get("USD")
                try:
                    rate = float(raw)
                except (TypeError, ValueError):
                    continue
                # A $0.00 dimension is a free-tier or placeholder row.
                if rate > 0:
                    rates.append(rate)
    return min(rates) if rates else None


def _short_reason(exc: Exception) -> str:
    """One readable line for the report's notes, never a stack trace."""
    name = type(exc).__name__
    text = str(exc).strip().splitlines()
    return f"{name}: {text[0]}" if text else name
