"""A sample account, so you can read a report before trusting us with yours.

`preflight demo` runs the **real** checks - the same functions, the same
guards, the same arithmetic - against canned API responses instead of a live
account. That's deliberate. A hand-written sample report drifts from the
code the moment a check changes its mind about something, and the first
thing it would mislead you about is what the tool actually does.

The dates are relative to today, so the demo never looks stale, and the
account is shaped like a real small one: a couple of regions, a handful of
genuine findings, several near-misses that the guards correctly leave
alone, and one finding the account has accepted.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

from preflight.core.accept import ACCEPT_FILENAME, Acceptance
from preflight.core.report import Account, ScanResult
from preflight.core.scan import ScanContext, ScanProgress, run_module
from preflight.core.session import AwsSession, Identity
from preflight.core.spend import ServiceSpend, Spend
from preflight.modules.bus_factor import BUS_FACTOR
from preflight.modules.cost import COST
from preflight.modules.delivery import DELIVERY
from preflight.modules.observability import OBSERVABILITY
from preflight.modules.reliability import RELIABILITY
from preflight.modules.security import SECURITY
from preflight.modules.upgrades import UPGRADES

ACCOUNT_ID = "123456789012"
REGIONS = ("us-east-1", "eu-west-1")
LOOKBACK_DAYS = 14
MODULES = (COST, OBSERVABILITY, SECURITY, RELIABILITY, DELIVERY, BUS_FACTOR, UPGRADES)

IDENTITY = Identity(
    account_id=ACCOUNT_ID,
    arn=f"arn:aws:sts::{ACCOUNT_ID}:assumed-role/PreflightReadOnlyRole/preflight-scan",
    user_id="AROAEXAMPLEDEMO:preflight-scan",
)

SPEND = Spend(
    period="",  # filled in at build time, relative to today
    total_usd=4812.44,
    currency="USD",
    services=(
        ServiceSpend("Amazon Elastic Compute Cloud - Compute", 1894.12),
        ServiceSpend("Amazon Relational Database Service", 1120.80),
        ServiceSpend("EC2 - Other", 742.19),
        ServiceSpend("Amazon Simple Storage Service", 410.55),
        ServiceSpend("AWS Lambda", 188.03),
    ),
)


#: How long the sample account's one acceptance still has to run.
ACCEPTED_FOR_DAYS = 60


def acceptances(now: datetime) -> tuple[Acceptance, ...]:
    """What the sample account has decided to live with.

    One finding, so the report shows what accepting looks like: the manual
    snapshot taken before the v2 cutover is over a year old, which is
    exactly what the check looks for - and exactly what it's for. Tagging
    it preflight:ignore would silence it for good; accepting it puts a date
    on the decision.
    """
    return (
        Acceptance(
            finding="cost/old-database-snapshots/us-east-1/app-prod-before-v2-cutover",
            reason="The rollback point for the v2 cutover. "
            "Delete it once the old schema is retired.",
            until=(now + timedelta(days=ACCEPTED_FOR_DAYS)).date(),
            by="maya",
        ),
    )


def build(now: datetime | None = None, progress: ScanProgress | None = None) -> ScanResult:
    """Run every shipped module against the sample account and return the report.

    `progress` is the same hook a real scan draws its per-check lines with,
    so the CLI can report the sample arriving a check at a time rather than
    all at once.
    """
    started = datetime.now(UTC)
    now = now or started
    session = DemoSession(now)
    ctx = ScanContext(session, regions=REGIONS, lookback_days=LOOKBACK_DAYS, now=now)
    outcomes = [
        outcome for module in MODULES for outcome in run_module(ctx, module, progress=progress)
    ]
    last_month = (now.replace(day=1) - timedelta(days=1)).strftime("%Y-%m")

    return ScanResult(
        account=Account.of(IDENTITY),
        regions=REGIONS,
        outcomes=tuple(outcomes),
        modules=MODULES,
        started_at=started,
        finished_at=datetime.now(UTC),
        lookback_days=LOOKBACK_DAYS,
        credentials="sample data - no AWS calls were made",
        command="preflight demo",
        spend=Spend(
            period=last_month,
            total_usd=SPEND.total_usd,
            currency=SPEND.currency,
            services=SPEND.services,
        ),
        notes=tuple(ctx.notes),
        demo=True,
    ).accepting(acceptances(now), source=ACCEPT_FILENAME, today=now.date())


# --- the fake account -----------------------------------------------------


class DemoSession(AwsSession):
    """A real session with the client factory replaced.

    Subclassing rather than reimplementing means region discovery, identity
    and error handling are the shipping code - so the demo exercises the
    same path a real scan does, which is the whole point of it.
    """

    def __init__(self, now: datetime) -> None:
        super().__init__(None, home_region=REGIONS[0], source="sample data")
        self.now = now
        self._identity = IDENTITY
        self._demo_clients: dict[tuple[str, str], DemoClient] = {}

    def client(self, service: str, region: str | None = None) -> DemoClient:
        where = region or self.home_region
        key = (service, where)
        if key not in self._demo_clients:
            self._demo_clients[key] = DemoClient(service, where, self.now)
        return self._demo_clients[key]


class DemoClient:
    """A boto3-shaped object over canned data.

    Only implements what `core.aws` actually uses: `can_paginate`, and a
    method per operation. Filters are honoured where a check relies on them,
    because a check that passes `Filters=[{"status": "available"}]` and gets
    everything back would be being tested against the wrong thing.
    """

    def __init__(self, service: str, region: str, now: datetime) -> None:
        self.service = service
        self.region = region
        self.now = now

    def can_paginate(self, _method: str) -> bool:
        return False

    def __getattr__(self, method: str) -> Any:
        if method.startswith("_"):
            # Only reached for a handler that doesn't exist. Answering it with
            # another lookup would recurse until the stack ran out.
            raise AttributeError(method)

        def call(**params: Any) -> dict[str, Any]:
            handler = getattr(self, f"_{method}", None)
            if handler is None:
                return {}
            return handler(**params)

        return call

    def _days_ago(self, days: float) -> datetime:
        return self.now - timedelta(days=days)

    # --- EC2 ---------------------------------------------------------------

    def _describe_regions(self, **_: Any) -> dict[str, Any]:
        return {"Regions": [{"RegionName": region} for region in REGIONS]}

    def _describe_volumes(self, **params: Any) -> dict[str, Any]:
        volumes = _VOLUMES.get(self.region, [])
        built = [self._volume(volume) for volume in volumes]
        wanted = _filter_values(params, "status")
        if wanted:
            built = [volume for volume in built if volume["State"] in wanted]
        return {"Volumes": built}

    def _volume(self, spec: dict[str, Any]) -> dict[str, Any]:
        volume = dict(spec)
        volume["CreateTime"] = self._days_ago(volume.pop("age_days"))
        volume.setdefault("State", "available")
        volume.setdefault("Attachments", [])
        return volume

    def _get_ebs_encryption_by_default(self, **_: Any) -> dict[str, Any]:
        # Turned on in us-east-1 a year ago, after the staging API's disks were
        # made. Nobody did the same in Ireland.
        return {"EbsEncryptionByDefault": self.region == "us-east-1"}

    def _describe_addresses(self, **_: Any) -> dict[str, Any]:
        return {"Addresses": list(_ADDRESSES.get(self.region, []))}

    def _describe_nat_gateways(self, **_: Any) -> dict[str, Any]:
        gateways = []
        for spec in _NAT_GATEWAYS.get(self.region, []):
            gateway = dict(spec)
            gateway["CreateTime"] = self._days_ago(gateway.pop("age_days"))
            gateways.append(gateway)
        return {"NatGateways": gateways}

    def _describe_snapshots(self, **params: Any) -> dict[str, Any]:
        everyone = "all" in (params.get("RestorableByUserIds") or ())
        snapshots = []
        for spec in _SNAPSHOTS.get(self.region, []):
            snapshot = dict(spec)
            if not snapshot.pop("shared_with_everyone", False) and everyone:
                continue
            snapshot["StartTime"] = self._days_ago(snapshot.pop("age_days"))
            snapshots.append(snapshot)
        return {"Snapshots": snapshots}

    def _describe_images(self, **params: Any) -> dict[str, Any]:
        wanted = set(params.get("ImageIds") or ())
        images = []
        for spec in _IMAGES.get(self.region, []):
            image = dict(spec)
            image["CreationDate"] = self._days_ago(image.pop("age_days")).strftime(
                "%Y-%m-%dT%H:%M:%S.000Z"
            )
            if wanted and image["ImageId"] not in wanted:
                continue
            if not wanted and image.pop("public", False):
                # Owners=["self"]: an Amazon image isn't ours.
                continue
            images.append(image)
        return {"Images": images}

    def _describe_instances(self, **params: Any) -> dict[str, Any]:
        wanted = _filter_values(params, "instance-state-name")
        instances = []
        for spec in _INSTANCES.get(self.region, []):
            instance = dict(spec)
            instance["LaunchTime"] = self._days_ago(instance.pop("age_days"))
            stopped = instance.pop("stopped_days_ago", None)
            if stopped is not None:
                when = self._days_ago(stopped).strftime("%Y-%m-%d %H:%M:%S")
                instance["StateTransitionReason"] = f"User initiated ({when} GMT)"
            state = instance["State"]["Name"]
            if not wanted or state in wanted:
                instances.append(instance)
        return {"Reservations": [{"Instances": instances}] if instances else []}

    # --- Auto Scaling ------------------------------------------------------

    def _describe_auto_scaling_groups(self, **_: Any) -> dict[str, Any]:
        groups = []
        for spec in _ASGS.get(self.region, []):
            group = dict(spec)
            group["CreatedTime"] = self._days_ago(group.pop("age_days"))
            groups.append(group)
        return {"AutoScalingGroups": groups}

    # --- Load balancers ----------------------------------------------------

    def _describe_load_balancers(self, **_: Any) -> dict[str, Any]:
        if self.service == "elb":
            return {"LoadBalancerDescriptions": self._classic()}
        balancers = []
        for spec in _BALANCERS.get(self.region, []):
            balancer = dict(spec)
            balancer["CreatedTime"] = self._days_ago(balancer.pop("age_days"))
            balancers.append(balancer)
        return {"LoadBalancers": balancers}

    def _classic(self) -> list[dict[str, Any]]:
        balancers = []
        for spec in _CLASSIC_BALANCERS.get(self.region, []):
            balancer = dict(spec)
            balancer["CreatedTime"] = self._days_ago(balancer.pop("age_days"))
            balancers.append(balancer)
        return balancers

    def _describe_target_groups(self, **_: Any) -> dict[str, Any]:
        return {"TargetGroups": list(_TARGET_GROUPS.get(self.region, []))}

    def _describe_target_health(self, **params: Any) -> dict[str, Any]:
        targets = _TARGET_HEALTH.get(str(params.get("TargetGroupArn")), [])
        return {"TargetHealthDescriptions": list(targets)}

    # --- RDS ---------------------------------------------------------------

    def _describe_db_instances(self, **_: Any) -> dict[str, Any]:
        return {"DBInstances": list(_DATABASES.get(self.region, []))}

    def _describe_db_major_engine_versions(self, **_: Any) -> dict[str, Any]:
        """Dated relative to today, like everything else in the sample."""
        versions = []
        for engine, major, standard_days_left in _DB_MAJOR_VERSIONS:
            standard_ends = self._days_ago(-standard_days_left)
            versions.append(
                {
                    "Engine": engine,
                    "MajorEngineVersion": major,
                    "SupportedEngineLifecycles": [
                        {
                            "LifecycleSupportName": "open-source-rds-standard-support",
                            "LifecycleSupportEndDate": standard_ends,
                        },
                        {
                            "LifecycleSupportName": "open-source-rds-extended-support",
                            "LifecycleSupportStartDate": standard_ends + timedelta(days=1),
                            "LifecycleSupportEndDate": standard_ends + timedelta(days=1095),
                        },
                    ],
                }
            )
        return {"DBMajorEngineVersions": versions}

    def _describe_db_snapshots(self, **params: Any) -> dict[str, Any]:
        wanted = params.get("SnapshotType")
        database = params.get("DBInstanceIdentifier")
        snapshots = []
        for spec in _DB_SNAPSHOTS.get(self.region, []):
            snapshot = dict(spec)
            snapshot["SnapshotCreateTime"] = self._days_ago(snapshot.pop("age_days"))
            if wanted and snapshot.get("SnapshotType") != wanted:
                continue
            if database and snapshot.get("DBInstanceIdentifier") != database:
                continue
            del snapshot["restorable_by"]
            snapshots.append(snapshot)
        return {"DBSnapshots": snapshots}

    def _describe_db_snapshot_attributes(self, **params: Any) -> dict[str, Any]:
        wanted = params.get("DBSnapshotIdentifier")
        for spec in _DB_SNAPSHOTS.get(self.region, []):
            if spec["DBSnapshotIdentifier"] == wanted:
                restore = {
                    "AttributeName": "restore",
                    "AttributeValues": list(spec["restorable_by"]),
                }
                return {"DBSnapshotAttributesResult": {"DBSnapshotAttributes": [restore]}}
        raise _no_such("DBSnapshotNotFound", "DescribeDBSnapshotAttributes")

    # --- ACM ---------------------------------------------------------------

    def _list_certificates(self, **_: Any) -> dict[str, Any]:
        summaries = []
        for spec in _CERTIFICATES.get(self.region, []):
            left = spec["days_left"]
            summary = {key: value for key, value in spec.items() if key[0].isupper()}
            summary["CertificateArn"] = self._certificate_arn(spec)
            summary["NotAfter"] = self._days_ago(-left)
            summary["NotBefore"] = self._days_ago(spec["lifetime_days"] - left)
            summary["Status"] = "ISSUED"
            summaries.append(summary)
        return {"CertificateSummaryList": summaries}

    def _describe_certificate(self, **params: Any) -> dict[str, Any]:
        for spec in _CERTIFICATES.get(self.region, []):
            if self._certificate_arn(spec) != params.get("CertificateArn"):
                continue
            detail: dict[str, Any] = {"InUseBy": spec.get("used_by", [])}
            if "renewal" in spec:
                renewal = dict(spec["renewal"])
                renewal["UpdatedAt"] = self._days_ago(renewal.pop("updated_days_ago"))
                detail["RenewalSummary"] = renewal
            return {"Certificate": detail}
        return {}

    def _certificate_arn(self, spec: dict[str, Any]) -> str:
        return f"arn:aws:acm:{self.region}:{ACCOUNT_ID}:certificate/{spec['id']}"

    # --- EKS ---------------------------------------------------------------

    def _describe_cluster(self, **params: Any) -> dict[str, Any]:
        name = str(params.get("name"))
        spec = _EKS_CLUSTERS.get(self.region, {})[name]
        arn = f"arn:aws:eks:{self.region}:{ACCOUNT_ID}:cluster/{name}"
        return {"cluster": {"name": name, "arn": arn, "status": "ACTIVE", **spec}}

    def _describe_cluster_versions(self, **_: Any) -> dict[str, Any]:
        return {
            "clusterVersions": [
                {
                    "clusterVersion": version,
                    "endOfStandardSupportDate": self._days_ago(-days_left),
                    "endOfExtendedSupportDate": self._days_ago(-days_left - 365),
                }
                for version, days_left in _EKS_VERSIONS
            ]
        }

    # --- Lambda ------------------------------------------------------------

    def _list_functions(self, **_: Any) -> dict[str, Any]:
        return {
            "Functions": [
                {
                    "FunctionName": name,
                    "FunctionArn": f"arn:aws:lambda:{self.region}:{ACCOUNT_ID}:function:{name}",
                    "Runtime": runtime,
                }
                for name, runtime in _FUNCTIONS.get(self.region, {}).items()
            ]
        }

    # --- ECS ---------------------------------------------------------------

    def _list_clusters(self, **_: Any) -> dict[str, Any]:
        if self.service == "eks":
            return {"clusters": list(_EKS_CLUSTERS.get(self.region, {}))}
        return {"clusterArns": list(_ECS_SERVICES.get(self.region, {}))}

    def _list_services(self, **params: Any) -> dict[str, Any]:
        services = _ECS_SERVICES.get(self.region, {}).get(str(params.get("cluster")), [])
        return {"serviceArns": [self._service_arn(spec) for spec in services]}

    def _describe_services(self, **params: Any) -> dict[str, Any]:
        cluster = str(params.get("cluster"))
        wanted = set(params.get("services") or ())
        described = []
        for spec in _ECS_SERVICES.get(self.region, {}).get(cluster, []):
            service = dict(spec)
            service["serviceArn"] = self._service_arn(spec)
            service["createdAt"] = self._days_ago(service.pop("age_days"))
            service["status"] = "ACTIVE"
            service["taskDefinition"] = (
                f"arn:aws:ecs:{self.region}:{ACCOUNT_ID}:task-definition/"
                + service.pop("task_definition")
            )
            service.setdefault("runningCount", service["desiredCount"])
            service.setdefault("schedulingStrategy", "REPLICA")
            service.setdefault("deployments", [{"status": "PRIMARY", "rolloutState": "COMPLETED"}])
            subnets = service.pop("subnets")
            service["networkConfiguration"] = {"awsvpcConfiguration": {"subnets": subnets}}
            if service["serviceArn"] in wanted:
                described.append(service)
        return {"services": described}

    def _describe_task_definition(self, **params: Any) -> dict[str, Any]:
        arn = str(params.get("taskDefinition"))
        image = _TASK_IMAGES.get(arn.rsplit("/", 1)[-1])
        if image is None:
            raise _no_such("ClientException", "DescribeTaskDefinition")
        return {
            "taskDefinition": {
                "taskDefinitionArn": arn,
                "containerDefinitions": [{"name": "app", "image": image}],
            }
        }

    # --- ECR ---------------------------------------------------------------

    def _describe_repositories(self, **_: Any) -> dict[str, Any]:
        return {"repositories": list(_REPOSITORIES.get(self.region, []))}

    # --- CloudFormation ----------------------------------------------------

    def _describe_stacks(self, **_: Any) -> dict[str, Any]:
        stacks = []
        for spec in _STACKS.get(self.region, []):
            stack = dict(spec)
            stack["StackId"] = (
                f"arn:aws:cloudformation:{self.region}:{ACCOUNT_ID}:stack/{stack['StackName']}/1"
            )
            stack["CreationTime"] = self._days_ago(stack.pop("age_days"))
            stack["LastUpdatedTime"] = self._days_ago(stack.pop("updated_days_ago"))
            drift: dict[str, Any] = {"StackDriftStatus": stack.pop("drift", "NOT_CHECKED")}
            checked = stack.pop("drift_checked_days_ago", None)
            if checked is not None:
                drift["LastCheckTimestamp"] = self._days_ago(checked)
            stack["DriftInformation"] = drift
            stack.setdefault("Tags", [])
            stacks.append(stack)
        return {"Stacks": stacks}

    def _describe_stack_resource_drifts(self, **params: Any) -> dict[str, Any]:
        name = str(params.get("StackName")).split("/")[1]
        wanted = set(params.get("StackResourceDriftStatusFilters") or ())
        drifts = [
            {"LogicalResourceId": logical, "StackResourceDriftStatus": status}
            for logical, status in _STACK_DRIFTS.get(name, [])
            if not wanted or status in wanted
        ]
        return {"StackResourceDrifts": drifts}

    def _service_arn(self, spec: dict[str, Any]) -> str:
        return f"arn:aws:ecs:{self.region}:{ACCOUNT_ID}:service/main/{spec['serviceName']}"

    # --- CloudWatch --------------------------------------------------------

    def _get_metric_statistics(self, **params: Any) -> dict[str, Any]:
        metric = str(params.get("MetricName"))
        dimensions = {d["Name"]: d["Value"] for d in params.get("Dimensions", ())}
        target = next(iter(dimensions.values()), "")
        series = _METRICS.get((metric, target))
        if series is None:
            return {"Datapoints": []}
        points = []
        for index, value in enumerate(series["values"]):
            points.append(
                {
                    "Timestamp": self._days_ago(index / 24 if series["hourly"] else index),
                    series["statistic"]: value,
                    "Average": value,
                }
            )
        return {"Datapoints": points}

    def _describe_alarms(self, **params: Any) -> dict[str, Any]:
        wanted = set(params.get("AlarmTypes") or ("MetricAlarm",))
        alarms = _ALARMS.get(self.region, [])
        return {
            "MetricAlarms": [a for a in alarms if "AlarmRule" not in a]
            if "MetricAlarm" in wanted
            else [],
            "CompositeAlarms": [a for a in alarms if "AlarmRule" in a]
            if "CompositeAlarm" in wanted
            else [],
        }

    # --- SNS ---------------------------------------------------------------

    def _list_topics(self, **_: Any) -> dict[str, Any]:
        return {"Topics": [{"TopicArn": topic} for topic in _TOPICS.get(self.region, [])]}

    def _list_subscriptions(self, **_: Any) -> dict[str, Any]:
        return {"Subscriptions": list(_SUBSCRIPTIONS.get(self.region, []))}

    # --- CloudWatch Logs ---------------------------------------------------

    def _describe_log_groups(self, **_: Any) -> dict[str, Any]:
        groups = []
        for spec in _LOG_GROUPS.get(self.region, []):
            group = dict(spec)
            created = self._days_ago(group.pop("age_days"))
            group["creationTime"] = int(created.timestamp() * 1000)
            group["storedBytes"] = int(group.pop("stored_gb") * 1024**3)
            group["logGroupArn"] = (
                f"arn:aws:logs:{self.region}:{ACCOUNT_ID}:log-group:{group['logGroupName']}"
            )
            groups.append(group)
        return {"logGroups": groups}

    # --- Cost Explorer -----------------------------------------------------

    def _get_cost_and_usage(self, **_: Any) -> dict[str, Any]:
        return {
            "ResultsByTime": [
                {
                    "Groups": [
                        {
                            "Keys": [service.name],
                            "Metrics": {
                                "UnblendedCost": {
                                    "Amount": str(service.amount_usd),
                                    "Unit": "USD",
                                }
                            },
                        }
                        for service in SPEND.services
                    ]
                }
            ]
        }

    # --- IAM -------------------------------------------------------------

    def _get_account_summary(self, **_: Any) -> dict[str, Any]:
        return {"SummaryMap": dict(_ACCOUNT_SUMMARY)}

    def _list_users(self, **_: Any) -> dict[str, Any]:
        users = []
        for name, spec in _USERS.items():
            user = {
                "UserName": name,
                "Arn": f"arn:aws:iam::{ACCOUNT_ID}:user/{name}",
                "CreateDate": self._days_ago(spec["age_days"]),
            }
            if spec.get("signed_in_days_ago") is not None:
                user["PasswordLastUsed"] = self._days_ago(spec["signed_in_days_ago"])
            users.append(user)
        return {"Users": users}

    def _get_login_profile(self, **params: Any) -> dict[str, Any]:
        name = str(params.get("UserName"))
        if not _USERS[name].get("password"):
            raise _no_such("NoSuchEntity", "GetLoginProfile")
        return {"LoginProfile": {"UserName": name}}

    def _list_mfa_devices(self, **params: Any) -> dict[str, Any]:
        name = str(params.get("UserName"))
        if not _USERS[name].get("mfa"):
            return {"MFADevices": []}
        return {"MFADevices": [{"SerialNumber": f"arn:aws:iam::{ACCOUNT_ID}:mfa/{name}"}]}

    def _list_user_tags(self, **params: Any) -> dict[str, Any]:
        return {"Tags": list(_USERS[str(params.get("UserName"))].get("tags", []))}

    def _list_access_keys(self, **params: Any) -> dict[str, Any]:
        keys = _USERS[str(params.get("UserName"))].get("keys", [])
        return {
            "AccessKeyMetadata": [
                {
                    "AccessKeyId": key["id"],
                    "Status": key.get("status", "Active"),
                    "CreateDate": self._days_ago(key["age_days"]),
                }
                for key in keys
            ]
        }

    def _get_access_key_last_used(self, **params: Any) -> dict[str, Any]:
        wanted = str(params.get("AccessKeyId"))
        for spec in _USERS.values():
            for key in spec.get("keys", []):
                if key["id"] != wanted:
                    continue
                used: dict[str, Any] = {"ServiceName": key.get("service", "N/A")}
                if key.get("used_days_ago") is not None:
                    used["LastUsedDate"] = self._days_ago(key["used_days_ago"])
                return {"AccessKeyLastUsed": used}
        return {}

    def _list_entities_for_policy(self, **params: Any) -> dict[str, Any]:
        if not str(params.get("PolicyArn", "")).endswith("/AdministratorAccess"):
            return {}
        return {
            "User": {"PolicyUsers": [{"UserName": name} for name in _ADMIN_USERS]},
            "Group": {"PolicyGroups": [{"GroupName": name} for name in _GROUPS]},
            "Role": {"PolicyRoles": []},
        }.get(str(params.get("EntityFilter")), {})

    def _get_group(self, **params: Any) -> dict[str, Any]:
        members = _GROUPS.get(str(params.get("GroupName")), [])
        return {"Users": [{"UserName": name} for name in members]}

    # --- Security groups ---------------------------------------------------

    def _describe_security_groups(self, **_: Any) -> dict[str, Any]:
        return {"SecurityGroups": list(_SECURITY_GROUPS.get(self.region, []))}

    def _describe_network_interfaces(self, **_: Any) -> dict[str, Any]:
        interfaces = [
            {"NetworkInterfaceId": f"eni-0a1b2c3d4e5f6{index:04x}", "Groups": [{"GroupId": g}]}
            for index, g in enumerate(_INTERFACES.get(self.region, []))
        ]
        return {"NetworkInterfaces": interfaces}

    # --- S3 ----------------------------------------------------------------

    def _list_buckets(self, **_: Any) -> dict[str, Any]:
        return {"Buckets": [{"Name": name} for name in _BUCKETS]}

    def _get_bucket_location(self, **params: Any) -> dict[str, Any]:
        region = _BUCKETS[str(params.get("Bucket"))]["region"]
        return {"LocationConstraint": None if region == "us-east-1" else region}

    def _get_bucket_policy_status(self, **params: Any) -> dict[str, Any]:
        bucket = _BUCKETS[str(params.get("Bucket"))]
        if "public" not in bucket:
            raise _no_such("NoSuchBucketPolicy", "GetBucketPolicyStatus")
        return {"PolicyStatus": {"IsPublic": bucket["public"]}}

    def _get_public_access_block(self, **params: Any) -> dict[str, Any]:
        bucket = _BUCKETS[str(params.get("Bucket"))]
        if bucket.get("block") is None:
            raise _no_such("NoSuchPublicAccessBlockConfiguration", "GetPublicAccessBlock")
        return {"PublicAccessBlockConfiguration": dict(bucket["block"])}

    # --- CloudTrail --------------------------------------------------------

    def _describe_trails(self, **_: Any) -> dict[str, Any]:
        return {"trailList": list(_TRAILS.get(self.region, []))}

    def _get_trail_status(self, **_: Any) -> dict[str, Any]:
        return {"IsLogging": True}

    def _lookup_events(self, **_: Any) -> dict[str, Any]:
        events = []
        for index, (who, count, extra) in enumerate(_CHANGES.get(self.region, [])):
            for n in range(count):
                record = {
                    "eventSource": "ec2.amazonaws.com",
                    "eventName": "ModifyInstanceAttribute",
                    "eventTime": self._days_ago(n % 28 + 0.5).isoformat(),
                    "userIdentity": who,
                    **extra,
                }
                events.append(
                    {
                        "EventId": f"{self.region}-{index}-{n}",
                        "CloudTrailEvent": json.dumps(record),
                    }
                )
        return {"Events": events}

    # --- Tags --------------------------------------------------------------

    def _get_resources(self, **_: Any) -> dict[str, Any]:
        return {"ResourceTagMappingList": list(_TAGGED.get(self.region, []))}


def _filter_values(params: dict[str, Any], name: str) -> set[str]:
    """Pull one filter's values out of an EC2-style `Filters` argument."""
    for entry in params.get("Filters", ()):
        if entry.get("Name") == name:
            return {str(value) for value in entry.get("Values", ())}
    return set()


def _no_such(code: str, operation: str) -> Exception:
    """What AWS says when there's nothing there - which is often the answer."""
    from botocore.exceptions import ClientError

    return ClientError({"Error": {"Code": code, "Message": "not found"}}, operation)


def _tags(**pairs: str) -> list[dict[str, str]]:
    return [{"Key": key, "Value": value} for key, value in pairs.items()]


def _hours(value: float, count: int = 336) -> dict[str, Any]:
    return {"values": [value] * count, "statistic": "Maximum", "hourly": True}


def _days(value: float, statistic: str = "Sum", count: int = 14) -> dict[str, Any]:
    return {"values": [value] * count, "statistic": statistic, "hourly": False}


# --- the data -------------------------------------------------------------
#
# Shaped like a two-year-old startup account: a staging environment somebody
# half-deleted, a migration that left its disks behind, and one box that was
# sized for a launch that didn't happen.

_VOLUMES: dict[str, list[dict[str, Any]]] = {
    "us-east-1": [
        {
            "VolumeId": "vol-0a1b2c3d4e5f60001",
            "Size": 500,
            "VolumeType": "gp3",
            "age_days": 212,
            "Encrypted": True,
            "Tags": _tags(Name="postgres-migration-old", Owner="platform"),
        },
        {
            "VolumeId": "vol-0a1b2c3d4e5f60002",
            "Size": 120,
            "VolumeType": "gp2",
            "age_days": 95,
            "Encrypted": True,
            "Tags": _tags(Name="jenkins-data"),
        },
        {
            # Detached three days ago: a migration in progress, not waste.
            "VolumeId": "vol-0a1b2c3d4e5f60003",
            "Size": 30,
            "VolumeType": "gp3",
            "age_days": 3,
            "Encrypted": True,
            "Tags": _tags(Name="restore-test"),
        },
        {
            "VolumeId": "vol-0a1b2c3d4e5f60010",
            "Size": 200,
            "VolumeType": "gp3",
            "age_days": 400,
            "State": "in-use",
            "Attachments": [{"InstanceId": "i-0dd1ce4455667701"}],
            "Tags": _tags(Name="staging-api-root"),
        },
        {
            "VolumeId": "vol-0a1b2c3d4e5f60011",
            "Size": 300,
            "VolumeType": "gp2",
            "age_days": 400,
            "State": "in-use",
            "Attachments": [{"InstanceId": "i-0dd1ce4455667701"}],
            "Tags": _tags(Name="staging-api-data"),
        },
        {
            "VolumeId": "vol-0a1b2c3d4e5f60012",
            "Size": 100,
            "VolumeType": "gp3",
            "age_days": 300,
            "State": "in-use",
            "Encrypted": True,
            "Attachments": [{"InstanceId": "i-0b5a9c1d2e3f40001"}],
        },
        {
            # From a launch template written before gp3 was. The staging disk
            # above is gp2 too, but the thing to do with that one is delete it.
            "VolumeId": "vol-0a1b2c3d4e5f60013",
            "Size": 900,
            "VolumeType": "gp2",
            "age_days": 300,
            "State": "in-use",
            "Encrypted": True,
            "Attachments": [{"InstanceId": "i-0b5a9c1d2e3f40002"}],
            "Tags": _tags(Name="api-1-data", Owner="platform"),
        },
        {
            "VolumeId": "vol-0a1b2c3d4e5f60014",
            "Size": 100,
            "VolumeType": "gp2",
            "age_days": 300,
            "State": "in-use",
            "Encrypted": True,
            "Attachments": [{"InstanceId": "i-0b5a9c1d2e3f40002"}],
            "Tags": _tags(Name="api-1-root", Owner="platform"),
        },
    ],
    "eu-west-1": [
        {
            "VolumeId": "vol-0f9e8d7c6b5a40001",
            "Size": 1000,
            "VolumeType": "st1",
            "age_days": 540,
            "Tags": _tags(Name="analytics-scratch", Owner="data"),
        },
        {
            # Deliberately kept, and tagged to say so.
            "VolumeId": "vol-0f9e8d7c6b5a40002",
            "Size": 250,
            "VolumeType": "gp3",
            "age_days": 300,
            "Tags": _tags(Name="legal-hold-2024", **{"preflight:ignore": "retention"}),
        },
    ],
}

_ADDRESSES: dict[str, list[dict[str, Any]]] = {
    "us-east-1": [
        {
            "AllocationId": "eipalloc-0123456789abcdef0",
            "PublicIp": "203.0.113.17",
            "PublicIpv4Pool": "amazon",
            "Tags": _tags(Name="old-bastion"),
        },
        {
            "AllocationId": "eipalloc-0123456789abcdef1",
            "PublicIp": "203.0.113.42",
            "PublicIpv4Pool": "amazon",
        },
        {
            # In use - not a finding.
            "AllocationId": "eipalloc-0123456789abcdef2",
            "PublicIp": "203.0.113.88",
            "PublicIpv4Pool": "amazon",
            "AssociationId": "eipassoc-0123456789abcdef0",
            "InstanceId": "i-0b5a9c1d2e3f40001",
        },
    ],
    "eu-west-1": [],
}

_NAT_GATEWAYS: dict[str, list[dict[str, Any]]] = {
    "us-east-1": [
        {
            "NatGatewayId": "nat-0123456789abcdef0",
            "State": "available",
            "SubnetId": "subnet-0aaaa1111bbbb2222",
            "age_days": 380,
            "Tags": _tags(Name="staging-nat", Environment="staging"),
        },
        {
            # Busy: skipped.
            "NatGatewayId": "nat-0123456789abcdef1",
            "State": "available",
            "SubnetId": "subnet-0cccc3333dddd4444",
            "age_days": 380,
            "Tags": _tags(Name="prod-nat"),
        },
    ],
    "eu-west-1": [
        {
            "NatGatewayId": "nat-0fedcba9876543210",
            "State": "available",
            "SubnetId": "subnet-0eeee5555ffff6666",
            "age_days": 200,
            "Tags": _tags(Name="eu-staging-nat"),
        }
    ],
}

_SNAPSHOTS: dict[str, list[dict[str, Any]]] = {
    "us-east-1": [
        {
            "SnapshotId": "snap-0123456789abcdef0",
            "VolumeId": "vol-0deadbeef00000001",
            "VolumeSize": 500,
            "State": "completed",
            "age_days": 430,
            "Description": "pre-migration backup of the old primary",
            "Tags": _tags(Name="pg-pre-migration"),
        },
        {
            # Backs a registered AMI - never flagged, whatever its age.
            "SnapshotId": "snap-0123456789abcdef1",
            "VolumeId": "vol-0deadbeef00000002",
            "VolumeSize": 80,
            "State": "completed",
            "age_days": 500,
            "Description": "golden image base",
        },
        {
            "SnapshotId": "snap-0123456789abcdef2",
            "VolumeId": "vol-0a1b2c3d4e5f60010",
            "VolumeSize": 200,
            "State": "completed",
            "age_days": 20,
            "Description": "nightly",
        },
        {
            # Made public to get it to a contractor's account, that one time.
            "SnapshotId": "snap-0123456789abcdef3",
            "VolumeId": "vol-0deadbeef00000003",
            "VolumeSize": 120,
            "State": "completed",
            "age_days": 75,
            "Description": "crm disk for the import",
            "shared_with_everyone": True,
            "Tags": _tags(Name="crm-import"),
        },
    ],
    "eu-west-1": [],
}

_IMAGES: dict[str, list[dict[str, Any]]] = {
    "us-east-1": [
        {
            "ImageId": "ami-0123456789abcdef0",
            "Name": "app-base-2025-04",
            "age_days": 590,
            "BlockDeviceMappings": [{"Ebs": {"SnapshotId": "snap-0123456789abcdef1"}}],
        },
        {
            # Amazon's own base image, recent: what the next build should start from.
            "ImageId": "ami-0f00dba5e2026a001",
            "Name": "al2023-ami-2023.6-kernel-6.1-x86_64",
            "age_days": 40,
            "public": True,
        },
        {
            # Published for customers to launch, and tagged to say so.
            "ImageId": "ami-0a6e27000000b0b01",
            "Name": "acme-agent-1.4",
            "age_days": 120,
            "Public": True,
            "Tags": _tags(**{"preflight:ignore": "published for customers"}),
        },
    ],
    "eu-west-1": [],
}

_INSTANCES: dict[str, list[dict[str, Any]]] = {
    "us-east-1": [
        {
            "InstanceId": "i-0dd1ce4455667701",
            "InstanceType": "m5.large",
            "State": {"Name": "stopped"},
            "age_days": 400,
            "stopped_days_ago": 118,
            # Its image went with the staging clean-up, but it's stopped: nothing to replace.
            "ImageId": "ami-0dead000000000001",
            "Tags": _tags(Name="staging-api", Environment="staging", Owner="platform"),
        },
        {
            # Stopped last week: somebody is working on it.
            "InstanceId": "i-0dd1ce4455667702",
            "InstanceType": "t3.medium",
            "State": {"Name": "stopped"},
            "age_days": 90,
            "stopped_days_ago": 6,
            "ImageId": "ami-0f00dba5e2026a001",
            "Tags": _tags(Name="perf-test-runner"),
        },
        {
            "InstanceId": "i-0b5a9c1d2e3f40001",
            "InstanceType": "m5.2xlarge",
            "State": {"Name": "running"},
            "age_days": 260,
            "Placement": {"Tenancy": "default"},
            # Built by hand from a console snapshot, which was later deleted.
            "ImageId": "ami-0c0ffee000000beef",
            "Tags": _tags(Name="reporting-worker", Owner="data"),
        },
        {
            # Genuinely busy: skipped.
            "InstanceId": "i-0b5a9c1d2e3f40002",
            "InstanceType": "c5.large",
            "State": {"Name": "running"},
            "age_days": 300,
            "Placement": {"Tenancy": "default"},
            # Launched from last spring's base image and patched by hand since.
            "ImageId": "ami-0123456789abcdef0",
            "Tags": _tags(Name="api-1"),
        },
    ],
    "eu-west-1": [],
}

_PROD_TARGETS = "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/prod/1"
_ADMIN_TARGETS = "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/prod-admin/2"

# --- what replaces it when it breaks --------------------------------------
#
# The API tier scales, but only replaces instances that crash outright: it
# was set up before the load balancer and never told to listen to it. The
# batch workers had healing suspended to debug a bad AMI last spring. The
# nightly ETL group sits in one zone, but it's parked at zero, so that's fine.

_ASGS: dict[str, list[dict[str, Any]]] = {
    "us-east-1": [
        {
            "AutoScalingGroupName": "api-asg",
            "Instances": [{"InstanceId": "i-0b5a9c1d2e3f40002"}],
            "MinSize": 1,
            "MaxSize": 4,
            "DesiredCapacity": 1,
            "AvailabilityZones": ["us-east-1a", "us-east-1b"],
            "HealthCheckType": "EC2",
            "TargetGroupARNs": [_PROD_TARGETS],
            "SuspendedProcesses": [],
            "Tags": _tags(Environment="production", Owner="platform"),
            "age_days": 420,
        },
        {
            "AutoScalingGroupName": "batch-workers",
            "Instances": [],
            "MinSize": 2,
            "MaxSize": 6,
            "DesiredCapacity": 2,
            "AvailabilityZones": ["us-east-1a", "us-east-1b", "us-east-1c"],
            "HealthCheckType": "EC2",
            "TargetGroupARNs": [],
            "SuspendedProcesses": [
                {"ProcessName": "ReplaceUnhealthy", "SuspensionReason": "User suspended"},
                {"ProcessName": "HealthCheck", "SuspensionReason": "User suspended"},
            ],
            "Tags": _tags(Owner="data"),
            "age_days": 380,
        },
        {
            # One zone, but parked at zero: nothing to heal.
            "AutoScalingGroupName": "nightly-etl",
            "Instances": [],
            "MinSize": 0,
            "MaxSize": 2,
            "DesiredCapacity": 0,
            "AvailabilityZones": ["us-east-1a"],
            "HealthCheckType": "EC2",
            "TargetGroupARNs": [],
            "SuspendedProcesses": [],
            "Tags": _tags(Owner="data"),
            "age_days": 200,
        },
    ],
    "eu-west-1": [],
}

_BALANCERS: dict[str, list[dict[str, Any]]] = {
    "us-east-1": [
        {
            "LoadBalancerArn": (
                "arn:aws:elasticloadbalancing:us-east-1:123456789012:"
                "loadbalancer/app/staging-alb/50dc6c495c0c9188"
            ),
            "LoadBalancerName": "staging-alb",
            "Type": "application",
            "State": {"Code": "active"},
            "age_days": 300,
        },
        {
            "LoadBalancerArn": (
                "arn:aws:elasticloadbalancing:us-east-1:123456789012:"
                "loadbalancer/app/prod-alb/9f1c2b3a4d5e6f70"
            ),
            "LoadBalancerName": "prod-alb",
            "Type": "application",
            "State": {"Code": "active"},
            "age_days": 420,
        },
    ],
    "eu-west-1": [],
}

_CLASSIC_BALANCERS: dict[str, list[dict[str, Any]]] = {
    "us-east-1": [
        {"LoadBalancerName": "legacy-site-elb", "Instances": [], "age_days": 1800},
    ],
    "eu-west-1": [],
}

_TARGET_GROUPS: dict[str, list[dict[str, Any]]] = {
    "us-east-1": [
        {
            "TargetGroupArn": (
                "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/staging/1"
            ),
            "TargetGroupName": "staging",
            "TargetType": "instance",
            "LoadBalancerArns": [
                "arn:aws:elasticloadbalancing:us-east-1:123456789012:"
                "loadbalancer/app/staging-alb/50dc6c495c0c9188"
            ],
        },
        {
            "TargetGroupArn": _PROD_TARGETS,
            "TargetGroupName": "prod",
            "TargetType": "instance",
            "LoadBalancerArns": [
                "arn:aws:elasticloadbalancing:us-east-1:123456789012:"
                "loadbalancer/app/prod-alb/9f1c2b3a4d5e6f70"
            ],
        },
        {
            # The /admin route. Its health check still asks for /healthz,
            # which the admin app stopped serving two releases ago.
            "TargetGroupArn": _ADMIN_TARGETS,
            "TargetGroupName": "prod-admin",
            "TargetType": "ip",
            "LoadBalancerArns": [
                "arn:aws:elasticloadbalancing:us-east-1:123456789012:"
                "loadbalancer/app/prod-alb/9f1c2b3a4d5e6f70"
            ],
        },
    ],
    "eu-west-1": [],
}

_TARGET_HEALTH: dict[str, list[dict[str, Any]]] = {
    "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/staging/1": [],
    _PROD_TARGETS: [
        {"Target": {"Id": "i-0b5a9c1d2e3f40002"}, "TargetHealth": {"State": "healthy"}},
    ],
    _ADMIN_TARGETS: [
        {
            "Target": {"Id": "10.0.3.17", "AvailabilityZone": "us-east-1a"},
            "TargetHealth": {
                "State": "unhealthy",
                "Reason": "Target.ResponseCodeMismatch",
                "Description": "Health checks failed with these codes: [404]",
            },
        },
        {
            "Target": {"Id": "10.0.4.22", "AvailabilityZone": "us-east-1b"},
            "TargetHealth": {
                "State": "unhealthy",
                "Reason": "Target.ResponseCodeMismatch",
                "Description": "Health checks failed with these codes: [404]",
            },
        },
    ],
}

# --- containers -----------------------------------------------------------
#
# The web service runs three tasks across two subnets. The checkout worker
# runs one, in the one subnet it was first deployed to. Notifications has
# been crash-looping since a secret was rotated. The preview app is allowed
# to be fragile, and the report builder only went up two days ago.

_ECS_SERVICES: dict[str, dict[str, list[dict[str, Any]]]] = {
    "us-east-1": {
        "arn:aws:ecs:us-east-1:123456789012:cluster/main": [
            {
                "serviceName": "web",
                "task_definition": "web:41",
                "desiredCount": 3,
                "subnets": ["subnet-0a11ce0000000001a", "subnet-0a11ce0000000001b"],
                "tags": [{"key": "Environment", "value": "production"}],
                "age_days": 300,
            },
            {
                "serviceName": "checkout-worker",
                "task_definition": "checkout-worker:12",
                "desiredCount": 1,
                "subnets": ["subnet-0a11ce0000000001a"],
                "tags": [{"key": "Environment", "value": "production"}],
                "age_days": 240,
            },
            {
                "serviceName": "notifications",
                "task_definition": "notifications:7",
                "desiredCount": 2,
                "runningCount": 0,
                "subnets": ["subnet-0a11ce0000000001a", "subnet-0a11ce0000000001b"],
                "tags": [],
                "age_days": 180,
            },
            {
                "serviceName": "preview",
                "task_definition": "preview:88",
                "desiredCount": 1,
                "subnets": ["subnet-0a11ce0000000001a"],
                "tags": [{"key": "env", "value": "preview"}],
                "age_days": 90,
            },
            {
                "serviceName": "report-builder",
                "task_definition": "report-builder:1",
                "desiredCount": 1,
                "subnets": ["subnet-0a11ce0000000001a"],
                "tags": [],
                "age_days": 2,
            },
        ]
    },
    "eu-west-1": {},
}

# --- delivery -------------------------------------------------------------
#
# Web deploys :latest, but from an ECR repository with immutable tags, so it
# can't move. The checkout worker's repository isn't, and notifications pulls
# an untagged image from GitHub's registry. The preview app runs :latest by
# design, and the report builder is two days old.

_ECR = "123456789012.dkr.ecr.us-east-1.amazonaws.com"

_TASK_IMAGES: dict[str, str] = {
    "web:41": f"{_ECR}/web:latest",
    "checkout-worker:12": f"{_ECR}/checkout:latest",
    "notifications:7": "ghcr.io/acme/notifier",
    "preview:88": f"{_ECR}/web:latest",
    "report-builder:1": f"{_ECR}/report-builder:latest",
}

_REPOSITORIES: dict[str, list[dict[str, Any]]] = {
    "us-east-1": [
        {"repositoryName": "web", "imageTagMutability": "IMMUTABLE"},
        {"repositoryName": "checkout", "imageTagMutability": "MUTABLE"},
        {"repositoryName": "report-builder", "imageTagMutability": "MUTABLE"},
    ],
    "eu-west-1": [],
}

# The data pipeline's last update failed and so did its rollback, almost a
# month ago; its nested queue stack failed with it. Someone opened a port on
# the app's security group in the console, and the network stack noticed.
# The search stack failed to create this morning - someone's on it.

_STACKS: dict[str, list[dict[str, Any]]] = {
    "us-east-1": [
        {
            "StackName": "app-prod",
            "StackStatus": "UPDATE_COMPLETE",
            "age_days": 600,
            "updated_days_ago": 3,
            "drift": "IN_SYNC",
            "drift_checked_days_ago": 3,
            "Tags": _tags(Environment="production"),
        },
        {
            "StackName": "network",
            "StackStatus": "UPDATE_COMPLETE",
            "age_days": 700,
            "updated_days_ago": 140,
            "drift": "DRIFTED",
            "drift_checked_days_ago": 12,
        },
        {
            "StackName": "data-pipeline",
            "StackStatus": "UPDATE_ROLLBACK_FAILED",
            "age_days": 400,
            "updated_days_ago": 26,
            "Tags": _tags(Owner="data"),
        },
        {
            "StackName": "data-pipeline-Queues-1X2Y3Z",
            "StackStatus": "UPDATE_ROLLBACK_FAILED",
            "age_days": 400,
            "updated_days_ago": 26,
            "ParentId": "arn:aws:cloudformation:us-east-1:123456789012:stack/data-pipeline/1",
        },
        {
            "StackName": "search",
            "StackStatus": "ROLLBACK_COMPLETE",
            "age_days": 0.2,
            "updated_days_ago": 0.2,
        },
    ],
    "eu-west-1": [
        {
            "StackName": "reports-eu",
            "StackStatus": "CREATE_COMPLETE",
            "age_days": 300,
            "updated_days_ago": 300,
        },
    ],
}

_STACK_DRIFTS: dict[str, list[tuple[str, str]]] = {
    "network": [("AppSecurityGroup", "MODIFIED"), ("PrivateRouteTable", "MODIFIED")],
}

_DATABASES: dict[str, list[dict[str, Any]]] = {
    "us-east-1": [
        {
            "DBInstanceIdentifier": "analytics-staging",
            "DBInstanceArn": "arn:aws:rds:us-east-1:123456789012:db:analytics-staging",
            "DBInstanceStatus": "stopped",
            "DBInstanceClass": "db.t3.large",
            "Engine": "postgres",
            "EngineVersion": "16.3",
            "AllocatedStorage": 1000,
            "StorageType": "gp2",
            "StorageEncrypted": True,
            "TagList": _tags(Name="analytics-staging", Owner="data"),
        },
        {
            # Multi-AZ, a week of backups: the one thing done properly.
            "DBInstanceIdentifier": "app-prod",
            "DBInstanceArn": "arn:aws:rds:us-east-1:123456789012:db:app-prod",
            "DBInstanceStatus": "available",
            "DBInstanceClass": "db.m6g.large",
            "Engine": "postgres",
            "EngineVersion": "14.12",
            "AllocatedStorage": 500,
            "StorageType": "gp3",
            "MultiAZ": True,
            "BackupRetentionPeriod": 7,
            "StorageEncrypted": True,
            "AvailabilityZone": "us-east-1a",
            "TagList": _tags(Name="app-prod", Environment="production"),
        },
        {
            # A copy of production to rehearse the migration on, public so a
            # laptop could reach it, using the group opened for the occasion.
            "DBInstanceIdentifier": "migration-rehearsal",
            "DBInstanceArn": "arn:aws:rds:us-east-1:123456789012:db:migration-rehearsal",
            "DBInstanceStatus": "available",
            "DBInstanceClass": "db.t4g.medium",
            "Engine": "postgres",
            "EngineVersion": "14.12",
            "AllocatedStorage": 500,
            "StorageType": "gp3",
            "MultiAZ": False,
            "BackupRetentionPeriod": 1,
            "AvailabilityZone": "us-east-1b",
            "PubliclyAccessible": True,
            "Endpoint": {"Port": 5432},
            "VpcSecurityGroups": [{"VpcSecurityGroupId": "sg-0db0deb000000db01"}],
            "TagList": _tags(Name="migration-rehearsal", Environment="staging", Owner="data"),
        },
    ],
    "eu-west-1": [
        {
            # Backups switched off to speed up a bulk import, and never back on.
            "DBInstanceIdentifier": "reports-eu",
            "DBInstanceArn": "arn:aws:rds:eu-west-1:123456789012:db:reports-eu",
            "DBInstanceStatus": "available",
            "DBInstanceClass": "db.t4g.medium",
            "Engine": "mysql",
            "EngineVersion": "8.0.35",
            "AllocatedStorage": 100,
            "StorageType": "gp3",
            "MultiAZ": False,
            "BackupRetentionPeriod": 0,
            "AvailabilityZone": "eu-west-1b",
            "InstanceCreateTime": "2025-09-01T00:00:00+00:00",
            # A public address, but its group only admits the VPC.
            "PubliclyAccessible": True,
            "Endpoint": {"Port": 3306},
            "VpcSecurityGroups": [{"VpcSecurityGroupId": "sg-0e0000000000eu001"}],
            "TagList": _tags(Name="reports-eu", Owner="data"),
        },
    ],
}

#: (engine, major version, days of standard support left). Production has two
#: months to upgrade; Ireland's MySQL ran out in the summer and nobody saw
#: the line on the bill.
_DB_MAJOR_VERSIONS: tuple[tuple[str, str, float], ...] = (
    ("mysql", "8.0", -145),
    ("mysql", "8.4", 950),
    ("postgres", "14", 68),
    ("postgres", "16", 800),
    ("postgres", "17", 1160),
)

#: The data team's trial of Kubernetes, two years on: one cluster still runs
#: the model training, and one was made last month and is up to date.
_EKS_CLUSTERS: dict[str, dict[str, dict[str, Any]]] = {
    "us-east-1": {
        "ml-training": {"version": "1.33", "tags": {"Owner": "data"}},
        "ml-serving": {"version": "1.36", "tags": {"Owner": "data", "Environment": "staging"}},
    },
}

#: (version, days of standard support left).
_EKS_VERSIONS: tuple[tuple[str, float], ...] = (("1.33", -147), ("1.36", 222), ("1.37", 343))

#: The thumbnailer was written in the first month and hasn't needed touching,
#: which is lucky, because it can't be. Runtimes are retired on real dates
#: rather than ones relative to today.
_FUNCTIONS: dict[str, dict[str, str]] = {
    "us-east-1": {
        "api-auth": "nodejs26.x",
        "billing-webhooks": "python3.8",
        "thumbnailer": "nodejs12.x",
        "sam-scratch": "nodejs14.x",
    },
}

_DB_SNAPSHOTS: dict[str, list[dict[str, Any]]] = {
    "us-east-1": [
        {
            "DBSnapshotIdentifier": "app-prod-before-v2-cutover",
            "DBSnapshotArn": (
                "arn:aws:rds:us-east-1:123456789012:snapshot:app-prod-before-v2-cutover"
            ),
            "DBInstanceIdentifier": "app-prod",
            "SnapshotType": "manual",
            "Status": "available",
            "Engine": "postgres",
            "AllocatedStorage": 500,
            "age_days": 410,
            "restorable_by": [],
            "TagList": [],
        },
        {
            "DBSnapshotIdentifier": "app-prod-recent",
            "DBSnapshotArn": "arn:aws:rds:us-east-1:123456789012:snapshot:app-prod-recent",
            "DBInstanceIdentifier": "app-prod",
            "SnapshotType": "manual",
            "Status": "available",
            "Engine": "postgres",
            "AllocatedStorage": 500,
            "age_days": 30,
            # Shared with one account by number, which is how to do it.
            "restorable_by": ["210987654321"],
            "TagList": [],
        },
        {
            # Shared with "all", because the auditor's account number was late.
            "DBSnapshotIdentifier": "app-prod-for-audit",
            "DBSnapshotArn": "arn:aws:rds:us-east-1:123456789012:snapshot:app-prod-for-audit",
            "DBInstanceIdentifier": "app-prod",
            "SnapshotType": "manual",
            "Status": "available",
            "Engine": "postgres",
            "AllocatedStorage": 500,
            "age_days": 52,
            "restorable_by": ["all"],
            "TagList": [],
        },
    ],
    "eu-west-1": [],
}

#: The shop's certificate was bought from a registrar two owners ago and
#: imported by hand. The API's is ACM's own, but someone tidying up DNS deleted
#: the record that proves the domain is theirs.
_CERTIFICATES: dict[str, list[dict[str, Any]]] = {
    "us-east-1": [
        {
            "id": "5e0c1a52-7d3b-4c1e-9a64-0c8d2f6b1a01",
            "DomainName": "shop.example.com",
            "Type": "IMPORTED",
            "RenewalEligibility": "INELIGIBLE",
            "InUse": True,
            "days_left": 11.5,
            "lifetime_days": 365,
            "used_by": [
                "arn:aws:elasticloadbalancing:us-east-1:123456789012:"
                "loadbalancer/app/prod-alb/50dc6c495c0c9188"
            ],
        },
        # Expires sooner, but nothing serves it any more.
        {
            "id": "5e0c1a52-7d3b-4c1e-9a64-0c8d2f6b1a02",
            "DomainName": "old-shop.example.com",
            "Type": "IMPORTED",
            "RenewalEligibility": "INELIGIBLE",
            "InUse": False,
            "days_left": 4.5,
            "lifetime_days": 365,
        },
        {
            "id": "5e0c1a52-7d3b-4c1e-9a64-0c8d2f6b1a03",
            "DomainName": "api.example.com",
            "Type": "AMAZON_ISSUED",
            "RenewalEligibility": "ELIGIBLE",
            "InUse": True,
            "days_left": 38.5,
            "lifetime_days": 198,
            "used_by": [f"arn:aws:cloudfront::{ACCOUNT_ID}:distribution/E1EXAMPLEDEMO"],
            "renewal": {
                "RenewalStatus": "PENDING_VALIDATION",
                "updated_days_ago": 6,
                "DomainValidationOptions": [
                    {"ValidationStatus": "SUCCESS", "ValidationMethod": "DNS"},
                    {"ValidationStatus": "PENDING_VALIDATION", "ValidationMethod": "DNS"},
                ],
            },
        },
        # Due soon too, but ACM has it in hand.
        {
            "id": "5e0c1a52-7d3b-4c1e-9a64-0c8d2f6b1a04",
            "DomainName": "www.example.com",
            "Type": "AMAZON_ISSUED",
            "RenewalEligibility": "ELIGIBLE",
            "InUse": True,
            "days_left": 41.5,
            "lifetime_days": 198,
            "renewal": {"RenewalStatus": "PENDING_AUTO_RENEWAL", "updated_days_ago": 2},
        },
    ],
}

_TAGGED: dict[str, list[dict[str, Any]]] = {
    "us-east-1": [
        # --- who owns what: most things say, a few were made in a hurry ---
        {
            "ResourceARN": f"arn:aws:lambda:us-east-1:{ACCOUNT_ID}:function:api-auth",
            "Tags": _tags(Name="api-auth", Owner="maya", Environment="production"),
        },
        {
            "ResourceARN": f"arn:aws:lambda:us-east-1:{ACCOUNT_ID}:function:billing-webhooks",
            "Tags": _tags(Owner="sam", Environment="production"),
        },
        {
            "ResourceARN": f"arn:aws:dynamodb:us-east-1:{ACCOUNT_ID}:table/sessions",
            "Tags": _tags(Name="sessions", Team="platform"),
        },
        {
            "ResourceARN": f"arn:aws:sqs:us-east-1:{ACCOUNT_ID}:email-outbox",
            "Tags": _tags(Owner="sam"),
        },
        # Thumbnails for every upload, and nobody's name on it.
        {
            "ResourceARN": f"arn:aws:lambda:us-east-1:{ACCOUNT_ID}:function:thumbnailer",
            "Tags": _tags(Name="thumbnailer", Environment="production"),
        },
        # Left over from the move off the old database; is anything reading it?
        {
            "ResourceARN": f"arn:aws:sqs:us-east-1:{ACCOUNT_ID}:legacy-import",
            "Tags": _tags(Name="legacy-import", Project="migration"),
        },
        # The network stack's VPC: the stack says who made it.
        {
            "ResourceARN": f"arn:aws:ec2:us-east-1:{ACCOUNT_ID}:vpc/vpc-0a1b2c3d4e5f60001",
            "Tags": _tags(**{"aws:cloudformation:stack-name": "network", "Name": "main"}),
        },
        # Someone's experiment, labelled as one.
        {
            "ResourceARN": f"arn:aws:lambda:us-east-1:{ACCOUNT_ID}:function:sam-scratch",
            "Tags": _tags(Environment="sandbox"),
        },
        {
            "ResourceARN": (
                "arn:aws:elasticloadbalancing:us-east-1:123456789012:"
                "loadbalancer/app/staging-alb/50dc6c495c0c9188"
            ),
            "Tags": _tags(Name="staging-alb", Environment="staging", Owner="platform"),
        },
        {
            "ResourceARN": "arn:aws:s3:::marketing-site",
            "Tags": _tags(**{"preflight:ignore": "static website, public on purpose"}),
        },
    ],
    "eu-west-1": [
        {
            "ResourceARN": "arn:aws:s3:::reports-eu-archive",
            "Tags": _tags(Name="reports-eu-archive"),
        },
    ],
}

#: `(metric, dimension value)` -> a flat series. Anything not listed here has
#: no datapoints at all, which is what a genuinely unused resource looks like.
_METRICS: dict[tuple[str, str], dict[str, Any]] = {
    ("BytesOutToDestination", "nat-0123456789abcdef0"): _days(0.0),
    ("ActiveConnectionCount", "nat-0123456789abcdef0"): _days(0.0, "Maximum"),
    ("BytesOutToDestination", "nat-0123456789abcdef1"): _days(84_000_000_000.0),
    ("ActiveConnectionCount", "nat-0123456789abcdef1"): _days(312.0, "Maximum"),
    ("BytesOutToDestination", "nat-0fedcba9876543210"): _days(0.0),
    ("ActiveConnectionCount", "nat-0fedcba9876543210"): _days(0.0, "Maximum"),
    ("CPUUtilization", "i-0b5a9c1d2e3f40001"): _hours(3.4),
    ("NetworkIn", "i-0b5a9c1d2e3f40001"): _days(1_200_000_000.0),
    ("CPUUtilization", "i-0b5a9c1d2e3f40002"): _hours(64.2),
    ("NetworkIn", "i-0b5a9c1d2e3f40002"): _days(40_000_000_000.0),
    # The migration was rehearsed, and the copy it was rehearsed on left running.
    ("DatabaseConnections", "migration-rehearsal"): _hours(0.0),
    ("DatabaseConnections", "app-prod"): _hours(38.0),
    ("DatabaseConnections", "reports-eu"): _hours(2.0),
    ("RequestCount", "app/prod-alb/9f1c2b3a4d5e6f70"): _days(2_400_000.0),
}

# --- what's watching it ---------------------------------------------------
#
# Somebody set up alarms once. The production balancer pages a real person;
# the database alarms go to a topic whose only subscriber never clicked the
# confirmation email; the staging alarm was muted during an incident; and
# the reporting database in Ireland was never given one at all.

_PAGER = "arn:aws:sns:us-east-1:123456789012:pager"
_OPS_ALERTS = "arn:aws:sns:us-east-1:123456789012:ops-alerts"


def _alarm(name: str, actions: list[str], dimension: tuple[str, str], **extra: Any) -> dict:
    return {
        "AlarmName": name,
        "AlarmArn": f"arn:aws:cloudwatch:us-east-1:123456789012:alarm:{name}",
        "AlarmActions": actions,
        "ActionsEnabled": True,
        "StateValue": "OK",
        "Dimensions": [{"Name": dimension[0], "Value": dimension[1]}],
        **extra,
    }


_ALARMS: dict[str, list[dict[str, Any]]] = {
    "us-east-1": [
        _alarm(
            "prod-alb-5xx",
            [_PAGER],
            ("LoadBalancer", "app/prod-alb/9f1c2b3a4d5e6f70"),
            Namespace="AWS/ApplicationELB",
            MetricName="HTTPCode_Target_5XX_Count",
        ),
        _alarm(
            "app-prod-cpu",
            [_OPS_ALERTS],
            ("DBInstanceIdentifier", "app-prod"),
            Namespace="AWS/RDS",
            MetricName="CPUUtilization",
        ),
        _alarm(
            "app-prod-free-storage",
            [_OPS_ALERTS],
            ("DBInstanceIdentifier", "app-prod"),
            Namespace="AWS/RDS",
            MetricName="FreeStorageSpace",
        ),
        _alarm(
            "staging-alb-latency",
            [_PAGER],
            ("LoadBalancer", "app/staging-alb/50dc6c495c0c9188"),
            Namespace="AWS/ApplicationELB",
            MetricName="TargetResponseTime",
            ActionsEnabled=False,
            StateValue="ALARM",
        ),
        # Scales the web tier. Doesn't need to tell anyone.
        _alarm(
            "web-cpu-high",
            [
                "arn:aws:autoscaling:us-east-1:123456789012:scalingPolicy:"
                "0a1b:autoScalingGroupName/web-asg:policyName/scale-out"
            ],
            ("AutoScalingGroupName", "web-asg"),
            Namespace="AWS/EC2",
            MetricName="CPUUtilization",
        ),
    ],
    "eu-west-1": [],
}

_TOPICS: dict[str, list[str]] = {
    "us-east-1": [_PAGER, _OPS_ALERTS],
    "eu-west-1": [],
}

_SUBSCRIPTIONS: dict[str, list[dict[str, Any]]] = {
    "us-east-1": [
        {"TopicArn": _PAGER, "Protocol": "https", "SubscriptionArn": f"{_PAGER}:7f3e"},
        {"TopicArn": _OPS_ALERTS, "Protocol": "email", "SubscriptionArn": "PendingConfirmation"},
    ],
    "eu-west-1": [],
}

_LOG_GROUPS: dict[str, list[dict[str, Any]]] = {
    "us-east-1": [
        {"logGroupName": "/aws/lambda/image-resizer", "stored_gb": 84.0, "age_days": 540},
        {
            "logGroupName": "/ecs/app-prod",
            "stored_gb": 22.0,
            "age_days": 420,
            "retentionInDays": 30,
        },
        {"logGroupName": "/aws/lambda/healthcheck", "stored_gb": 0.2, "age_days": 400},
    ],
    "eu-west-1": [
        {
            "logGroupName": "/aws/rds/instance/reports-eu/slowquery",
            "stored_gb": 12.5,
            "age_days": 210,
        },
        {"logGroupName": "/ecs/report-builder", "stored_gb": 3.0, "age_days": 2},
    ],
}

# --- who can get in -------------------------------------------------------
#
# The founders set the account up properly and then got busy. Root has MFA
# but kept the access key from the first week's CLI setup; the original
# contractor still has a console password; CI moved to OIDC and left its old
# key behind; somebody opened Postgres to the world to debug a migration;
# and the exports bucket was made public "just for the demo". A disk snapshot
# went public to reach a contractor's account, a database one to reach an
# auditor's, and both stayed public. The one trail
# was created in us-east-1 only, so Ireland goes unrecorded.

_ACCOUNT_SUMMARY: dict[str, int] = {
    "AccountMFAEnabled": 1,
    "AccountAccessKeysPresent": 1,
    "Users": 6,
}

_USERS: dict[str, dict[str, Any]] = {
    "maya": {"age_days": 700, "password": True, "mfa": True, "signed_in_days_ago": 1},
    "sam": {"age_days": 380, "password": True, "signed_in_days_ago": 6},
    "jordan-contractor": {"age_days": 610, "password": True, "signed_in_days_ago": 210},
    # Started this week; hasn't signed in yet, so hasn't had the chance.
    "new-hire": {"age_days": 2, "password": True},
    "deploy-bot": {
        "age_days": 650,
        "keys": [
            {"id": "AKIAEXAMPLEDEPLOY001", "age_days": 40, "used_days_ago": 0, "service": "ecr"},
        ],
    },
    "ci-legacy": {
        "age_days": 720,
        "keys": [
            {"id": "AKIAEXAMPLECILEGACY1", "age_days": 700, "used_days_ago": 160, "service": "s3"},
            # Already switched off - nothing to say about it.
            {"id": "AKIAEXAMPLECILEGACY2", "age_days": 690, "status": "Inactive"},
        ],
    },
}

_SECURITY_GROUPS: dict[str, list[dict[str, Any]]] = {
    "us-east-1": [
        {
            "GroupId": "sg-0a11ce0000000web1",
            "GroupName": "web",
            "IpPermissions": [
                {
                    "IpProtocol": "tcp",
                    "FromPort": 443,
                    "ToPort": 443,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                    "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
                },
                {
                    "IpProtocol": "tcp",
                    "FromPort": 80,
                    "ToPort": 80,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                },
            ],
            "Tags": _tags(Name="web"),
        },
        {
            "GroupId": "sg-0db0deb000000db01",
            "GroupName": "app-prod-db-debug",
            "IpPermissions": [
                {
                    "IpProtocol": "tcp",
                    "FromPort": 5432,
                    "ToPort": 5432,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                },
            ],
            "Tags": _tags(Name="app-prod-db-debug"),
        },
        {
            "GroupId": "sg-0b0057000000b0571",
            "GroupName": "bastion",
            "IpPermissions": [
                {
                    "IpProtocol": "tcp",
                    "FromPort": 22,
                    "ToPort": 22,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                },
            ],
            "Tags": _tags(Name="bastion", Owner="platform"),
        },
        # Wide open, and attached to nothing: untidy, not exposed.
        {
            "GroupId": "sg-0001d0000000rdp01",
            "GroupName": "windows-trial",
            "IpPermissions": [
                {
                    "IpProtocol": "tcp",
                    "FromPort": 3389,
                    "ToPort": 3389,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                },
            ],
            "Tags": [],
        },
    ],
    "eu-west-1": [
        {
            "GroupId": "sg-0e0000000000eu001",
            "GroupName": "reports-eu-db",
            "IpPermissions": [
                {
                    "IpProtocol": "tcp",
                    "FromPort": 3306,
                    "ToPort": 3306,
                    "IpRanges": [{"CidrIp": "10.20.0.0/16"}],
                },
            ],
            "Tags": _tags(Name="reports-eu-db"),
        },
    ],
}

#: One network interface per entry, using that group.
_INTERFACES: dict[str, list[str]] = {
    "us-east-1": [
        "sg-0a11ce0000000web1",
        "sg-0a11ce0000000web1",
        "sg-0db0deb000000db01",
        "sg-0b0057000000b0571",
    ],
    "eu-west-1": ["sg-0e0000000000eu001"],
}

_BLOCKED = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}

#: `public` missing means the bucket has no policy at all; `block` None means
#: Block Public Access was never configured on it.
_BUCKETS: dict[str, dict[str, Any]] = {
    "app-user-uploads": {"region": "us-east-1", "public": False, "block": _BLOCKED},
    "app-exports": {
        "region": "us-east-1",
        "public": True,
        "block": {"BlockPublicAcls": True, "IgnorePublicAcls": True},
    },
    "marketing-site": {"region": "us-east-1", "public": True, "block": None},
    "reports-eu-archive": {"region": "eu-west-1", "block": None},
    # Outside the scanned regions, so outside the report.
    "sydney-pilot": {"region": "ap-southeast-2", "public": True, "block": None},
}

_TRAILS: dict[str, list[dict[str, Any]]] = {
    "us-east-1": [
        {
            "Name": "audit",
            "TrailARN": f"arn:aws:cloudtrail:us-east-1:{ACCOUNT_ID}:trail/audit",
            "HomeRegion": "us-east-1",
            "IsMultiRegionTrail": False,
        }
    ],
    "eu-west-1": [],
}

# --- who it depends on ----------------------------------------------------
#
# Maya set the account up and still does most of it by hand: Sam pitches in
# now and then, and the GitHub deploy role ships the code. She's also the
# only admin - directly and through the group she made for it, which nobody
# else ever joined. The contractor's failed attempts, everyone's sign-ins
# and what auto scaling did on its own aren't changes anyone made.


def _user(name: str) -> dict[str, Any]:
    return {"type": "IAMUser", "userName": name, "arn": f"arn:aws:iam::{ACCOUNT_ID}:user/{name}"}


_DEPLOY_ROLE = {
    "type": "AssumedRole",
    "arn": f"arn:aws:sts::{ACCOUNT_ID}:assumed-role/github-deploy/run-1842",
    "sessionContext": {"sessionIssuer": {"userName": "github-deploy"}},
}

#: (who, how many, anything else on the record), per region.
_CHANGES: dict[str, list[tuple[dict[str, Any], int, dict[str, Any]]]] = {
    "us-east-1": [
        (_user("maya"), 44, {}),
        (_user("sam"), 4, {}),
        (_DEPLOY_ROLE, 160, {"eventSource": "ecs.amazonaws.com"}),
        (_user("sam"), 12, {"eventSource": "signin.amazonaws.com", "eventName": "ConsoleLogin"}),
        (_user("jordan-contractor"), 6, {"errorCode": "AccessDenied"}),
        (
            {"type": "AWSService", "invokedBy": "autoscaling.amazonaws.com"},
            30,
            {"eventName": "RunInstances"},
        ),
    ],
    "eu-west-1": [
        (_user("maya"), 14, {"eventSource": "rds.amazonaws.com"}),
    ],
}

#: Who holds AdministratorAccess directly, and the groups that carry it.
_ADMIN_USERS: tuple[str, ...] = ("maya",)
_GROUPS: dict[str, list[str]] = {"admins": ["maya"]}
