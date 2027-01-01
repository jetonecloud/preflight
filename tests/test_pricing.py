"""Prices and the arithmetic on top of them.

Two things matter here. The numbers have to be right, and when they can't
be known the answer has to be "no figure" rather than a plausible-looking
guess — a wrong dollar amount in a report is worse than a missing one.
"""

from __future__ import annotations

import json

import pytest
from botocore.exceptions import ClientError

from preflight.core import pricing
from preflight.core.findings import HOURS_PER_MONTH
from preflight.core.pricing import (
    EBS_FALLBACK,
    EBS_GB_MONTH,
    LOAD_BALANCER_HOUR,
    NAT_GATEWAY_HOUR,
    PUBLIC_IPV4_HOUR,
    RDS_SNAPSHOT_GB_MONTH,
    SNAPSHOT_FILL_RATIO,
    SNAPSHOT_GB_MONTH,
    Price,
    PriceBook,
    ebs_monthly,
    one_size_down,
    rds_storage_monthly,
    snapshot_monthly,
)


def test_hourly_prices_are_monthly_at_730_hours():
    assert NAT_GATEWAY_HOUR.monthly() == pytest.approx(0.045 * 730)
    assert PUBLIC_IPV4_HOUR.monthly() == pytest.approx(3.65)
    assert LOAD_BALANCER_HOUR["application"].monthly() == pytest.approx(16.425)


def test_monthly_prices_are_per_unit():
    assert EBS_GB_MONTH["gp3"].monthly(100) == pytest.approx(8.0)
    assert EBS_GB_MONTH["gp2"].monthly(100) == pytest.approx(10.0)


def test_a_derivation_reads_like_arithmetic():
    monthly, basis = ebs_monthly("gp3", 250)
    assert monthly == pytest.approx(20.0)
    assert "250" in basis and "gp3" in basis and "$0.08" in basis
    assert "us-east-1" in basis


def test_an_unknown_volume_type_uses_the_cheapest_tier():
    """Unfamiliar types can only ever understate an estimate."""
    monthly, basis = ebs_monthly("gp-future", 100)
    assert monthly == pytest.approx(EBS_FALLBACK.amount * 100)
    assert "cheapest" in basis


def test_snapshots_are_discounted_for_being_incremental():
    monthly, basis = snapshot_monthly(300)
    assert monthly == pytest.approx(300 * SNAPSHOT_FILL_RATIO * SNAPSHOT_GB_MONTH.amount)
    assert "33%" in basis
    assert monthly < SNAPSHOT_GB_MONTH.monthly(300)


def test_rds_storage_falls_back_to_its_own_cheapest_tier():
    known, _ = rds_storage_monthly("gp2", 100)
    unknown, basis = rds_storage_monthly("something-new", 100)
    assert known == pytest.approx(11.5)
    assert unknown <= known
    assert "cheapest" in basis


def test_rds_snapshot_rate_is_the_backup_rate():
    assert RDS_SNAPSHOT_GB_MONTH.unit == "GB-month"
    assert RDS_SNAPSHOT_GB_MONTH.amount == pytest.approx(0.095)


@pytest.mark.parametrize(
    "instance_type, expected",
    [
        ("m5.xlarge", "m5.large"),
        ("m5.large", "m5.medium"),
        ("t3.nano", None),
        ("c6i.24xlarge", "c6i.18xlarge"),  # the next rung; whether it exists is a pricing question
        ("nonsense", None),
        ("m5", None),
        ("m5.enormous", None),
    ],
)
def test_one_size_down(instance_type, expected):
    assert one_size_down(instance_type) == expected


def test_a_price_describes_itself_with_its_source():
    price = Price(0.05, "GB-month", "a note")
    assert "a note" in price.describe(10, "GB of something")
    assert "10" in price.describe(10, "GB of something")


# --- the pricing API ------------------------------------------------------


def product(rate: str, unit: str = "Hrs") -> str:
    return json.dumps(
        {
            "terms": {
                "OnDemand": {
                    "ABC.JRTCKXETXF": {
                        "priceDimensions": {
                            "ABC.JRTCKXETXF.6YS6EN2CT7": {
                                "unit": unit,
                                "pricePerUnit": {"USD": rate},
                            }
                        }
                    }
                }
            }
        }
    )


class FakePricing:
    def __init__(self, answer):
        self.answer = answer
        self.calls = 0

    def get_products(self, **params):
        self.calls += 1
        if isinstance(self.answer, BaseException):
            raise self.answer
        return self.answer


def test_the_api_price_wins_over_the_table():
    client = FakePricing({"PriceList": [product("0.5000")]})
    book = PriceBook(lambda: client)
    assert book.hourly("eu-west-2", "m5.large") == pytest.approx(0.5)
    assert book.used_api


def test_the_cheapest_rate_is_taken_and_zero_rows_ignored():
    client = FakePricing({"PriceList": [product("0.0000"), product("0.3000"), product("0.2000")]})
    assert PriceBook(lambda: client).hourly("us-east-1", "m5.large") == pytest.approx(0.2)


def test_non_hourly_dimensions_are_ignored():
    client = FakePricing({"PriceList": [product("4.0000", unit="Quantity")]})
    # Nothing usable from the API, so the built-in table answers instead.
    assert PriceBook(lambda: client).hourly("us-east-1", "m5.large") == pytest.approx(0.096)


def test_a_denied_pricing_call_falls_back_to_the_table_and_says_so():
    denied = ClientError({"Error": {"Code": "AccessDeniedException"}}, "GetProducts")
    book = PriceBook(lambda: FakePricing(denied))
    assert book.hourly("us-east-1", "m5.large") == pytest.approx(0.096)
    assert not book.used_api
    assert book.degraded_reason


def test_a_failed_api_is_not_retried_for_every_instance():
    denied = ClientError({"Error": {"Code": "AccessDeniedException"}}, "GetProducts")
    client = FakePricing(denied)
    book = PriceBook(lambda: client)
    book.hourly("us-east-1", "m5.large")
    book.hourly("us-east-1", "m5.xlarge")
    assert client.calls == 1


def test_an_unknown_type_with_no_api_has_no_price():
    assert PriceBook().hourly("us-east-1", "x9z.4xlarge") is None


def test_results_are_cached_per_region_and_type():
    client = FakePricing({"PriceList": [product("0.5000")]})
    book = PriceBook(lambda: client)
    book.hourly("us-east-1", "m5.large")
    book.hourly("us-east-1", "m5.large")
    assert client.calls == 1


def test_a_malformed_payload_is_not_a_price():
    client = FakePricing({"PriceList": ["{not json", json.dumps({"terms": {}})]})
    # Falls through to the table rather than raising.
    assert PriceBook(lambda: client).hourly("us-east-1", "m5.large") == pytest.approx(0.096)


def test_hours_per_month_is_the_aws_average():
    assert HOURS_PER_MONTH == 730


# --- extended support -----------------------------------------------------


@pytest.mark.parametrize(
    ("instance_class", "vcpus"),
    [
        ("db.t2.small", 1),
        ("db.t4g.medium", 2),
        ("db.m6g.large", 2),
        ("db.r6g.xlarge", 4),
        ("db.r6g.2xlarge", 8),
        ("db.r5.24xlarge", 96),
        ("db.serverless", None),
        ("db.m3.medium", None),
        ("db.r5.metal", None),
        ("", None),
    ],
)
def test_vcpus_come_from_the_class_or_not_at_all(instance_class, vcpus):
    assert pricing.database_vcpus(instance_class) == vcpus


def test_extended_support_doubles_in_its_third_year():
    first, basis = pricing.rds_extended_monthly("postgres", "13", 4, days_in=100)
    third, _ = pricing.rds_extended_monthly("postgres", "13", 4, days_in=800)
    assert first == pytest.approx(4 * 0.10 * 730)
    assert third == pytest.approx(first * 2)
    assert "4 vCPUs at $0.10/vCPU-hour x 730 hours" in basis


def test_aurora_mysql_2_does_not_double():
    monthly, _ = pricing.rds_extended_monthly("aurora-mysql", "5.7", 2, days_in=800)
    assert monthly == pytest.approx(2 * 0.10 * 730)


def test_the_eks_surcharge_leaves_out_what_every_cluster_pays():
    monthly, basis = pricing.eks_extended_monthly()
    assert monthly == pytest.approx(365)
    assert "$0.50/hour" in basis


# --- gp2 as gp3 -----------------------------------------------------------


@pytest.mark.parametrize(
    ("size", "performance", "saving"),
    [
        (100, (3000, 125), 2.0),
        (170, (3000, 125), 3.4),
        (200, (3000, 250), -1.0),  # matching its throughput costs more than it saves
        (900, (3000, 250), 13.0),
        (2000, (6000, 250), 20.0),
        (10000, (16000, 250), 130.0),
    ],
)
def test_gp3_is_priced_as_fast_as_the_gp2_it_replaces(size, performance, saving):
    assert pricing.gp3_performance(size) == performance
    assert pricing.gp3_saving_monthly(size) == pytest.approx(saving)


# --- databases ------------------------------------------------------------


def test_a_database_is_priced_by_engine_and_doubled_for_a_standby():
    book = PriceBook()
    assert book.database_hourly("us-east-1", "db.m6g.large", "mysql") == (0.152, False)
    assert book.database_hourly("us-east-1", "db.m6g.large", "postgres") == (0.159, False)
    rate, live = book.database_hourly("us-east-1", "db.m6g.large", "mariadb", multi_az=True)
    assert rate == pytest.approx(0.304)
    assert not live


def test_the_api_is_asked_for_the_database_it_is():
    asked = []

    class Recording(FakePricing):
        def get_products(self, **params):
            asked.append(params)
            return super().get_products(**params)

    client = Recording({"PriceList": [product("0.4000")]})
    book = PriceBook(lambda: client)
    for _ in range(2):
        assert book.database_hourly("eu-west-1", "db.r5.large", "postgres", multi_az=True) == (
            0.4,
            True,
        )
    (params,) = asked
    assert params["ServiceCode"] == "AmazonRDS"
    assert {item["Field"]: item["Value"] for item in params["Filters"]} == {
        "instanceType": "db.r5.large",
        "regionCode": "eu-west-1",
        "databaseEngine": "PostgreSQL",
        "deploymentOption": "Multi-AZ",
    }
    assert not book.used_api, "that's about instance prices, which came from nowhere"


def test_a_licensed_or_unknown_database_has_no_price():
    book = PriceBook()
    assert book.database_hourly("us-east-1", "db.m5.large", "sqlserver-se") is None
    assert book.database_hourly("us-east-1", "db.x9.large", "postgres") is None
