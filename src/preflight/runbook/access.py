"""What to run about the security and observability findings.

Closing something that's open can cut off whoever was relying on it, so
these look at who that might be first. The findings with no recipe - root's
keys, a person's MFA, an unencrypted database - need a person or a project,
and a command would only pretend otherwise.
"""

from __future__ import annotations

from preflight.core.findings import Finding
from preflight.runbook.commands import Command, Fill
from preflight.runbook.steps import Recipe, Recipes, change, look, permanent

#: Long enough to debug last month, and what the finding suggests.
RETENTION_DAYS = 30

#: Every setting there is. Leaving one off is how a bucket half-closes.
BLOCK_ALL = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}


# --- observability ----------------------------------------------------------


def silent_alarm(finding: Finding) -> Recipe | None:
    resource = finding.resource
    if resource.kind == "sns:topic":
        if "doesn't exist" in finding.title or not resource.arn:
            return None
        return Recipe(
            steps=(
                look(
                    "See who was meant to be told. PendingConfirmation means nobody clicked.",
                    Command(
                        "sns",
                        "ListSubscriptionsByTopic",
                        {"TopicArn": resource.arn},
                        resource.region,
                    ),
                ),
                change(
                    "Subscribe whoever is on call. They have to click the link AWS sends them.",
                    Command(
                        "sns",
                        "Subscribe",
                        {"TopicArn": resource.arn, "Protocol": "email"},
                        resource.region,
                        # `Endpoint` in the API: the CLI has its own --endpoint-url.
                        extra={"notification-endpoint": Fill("email-address")},
                    ),
                ),
            ),
            undo="Follow the unsubscribe link in any message.",
        )
    if "switched off" not in finding.title:
        return None
    names = {"AlarmNames": [resource.id]}
    return Recipe(
        steps=(
            look(
                "See what it will do once it can. If AlarmActions is empty, it needs one too.",
                Command(
                    "cloudwatch",
                    "DescribeAlarms",
                    {**names, "AlarmTypes": ["MetricAlarm", "CompositeAlarm"]},
                    resource.region,
                    query="[MetricAlarms,CompositeAlarms][].[AlarmName,StateValue,AlarmActions]",
                ),
            ),
            change(
                "Switch its actions back on.",
                Command("cloudwatch", "EnableAlarmActions", names, resource.region),
            ),
        ),
        undo="The same command with disable-alarm-actions.",
    )


def unwatched_database(finding: Finding) -> Recipe | None:
    resource = finding.resource
    if resource.kind != "rds:db":
        return None
    return Recipe(
        steps=(
            look(
                "Find a topic that someone is subscribed to.",
                Command(
                    "sns",
                    "ListSubscriptions",
                    {},
                    resource.region,
                    query="Subscriptions[].[TopicArn,Protocol,SubscriptionArn]",
                ),
            ),
            change(
                "Alarm when its CPU stays over 90% for 15 minutes. FreeStorageSpace deserves one "
                "as well, at a threshold that suits its size.",
                Command(
                    "cloudwatch",
                    "PutMetricAlarm",
                    {
                        "AlarmName": f"{resource.id}-cpu-high",
                        "Namespace": "AWS/RDS",
                        "MetricName": "CPUUtilization",
                        "Dimensions": [{"Name": "DBInstanceIdentifier", "Value": resource.id}],
                        "Statistic": "Average",
                        "Period": 300,
                        "EvaluationPeriods": 3,
                        "Threshold": 90,
                        "ComparisonOperator": "GreaterThanThreshold",
                        "AlarmActions": [Fill("topic-arn")],
                    },
                    resource.region,
                ),
            ),
        ),
        undo="Delete the alarm.",
    )


def endless_logs(finding: Finding) -> Recipe:
    group, region = finding.resource.id, finding.resource.region
    return Recipe(
        steps=(
            look(
                "Check what's in it, and whether anyone has to keep it for longer.",
                Command(
                    "logs",
                    "DescribeLogStreams",
                    {
                        "logGroupName": group,
                        "orderBy": "LastEventTime",
                        "descending": True,
                    },
                    region,
                    extra={"max-items": 5},
                ),
            ),
            permanent(
                f"Keep {RETENTION_DAYS} days. Everything older is deleted, within a few days.",
                Command(
                    "logs",
                    "PutRetentionPolicy",
                    {"logGroupName": group, "retentionInDays": RETENTION_DAYS},
                    region,
                ),
            ),
        ),
        undo="None for what has been deleted. Export it to S3 first if it might matter.",
    )


# --- security ---------------------------------------------------------------


def public_bucket(finding: Finding) -> Recipe:
    bucket, region = finding.resource.id, finding.resource.region
    return Recipe(
        steps=(
            look(
                "Read the policy, if it has one, for who relies on it. A website served straight "
                "from the bucket stops working at the next step.",
                Command("s3api", "GetBucketPolicy", {"Bucket": bucket}, region, query="Policy"),
            ),
            change(
                "Block public access. The policy stays, and stops applying to strangers.",
                Command(
                    "s3api",
                    "PutPublicAccessBlock",
                    {"Bucket": bucket, "PublicAccessBlockConfiguration": BLOCK_ALL},
                    region,
                ),
            ),
        ),
        undo="aws s3api delete-public-access-block on the same bucket, if it had no block before.",
    )


_NOT_RECALLED = (
    "Share it with the one account that needs it. Making it private doesn't recall copies, so "
    "change any password or key that was in it."
)


def public_snapshot(finding: Finding) -> Recipe:
    resource = finding.resource
    if resource.kind == "ec2:image":
        return Recipe(
            steps=(
                look(
                    "See who it's shared with: Group all is everyone.",
                    Command(
                        "ec2",
                        "DescribeImageAttribute",
                        {"ImageId": resource.id, "Attribute": "launchPermission"},
                        resource.region,
                    ),
                ),
                change(
                    "Stop sharing it with everyone. Accounts it's shared with by number keep it.",
                    Command(
                        "ec2",
                        "ModifyImageAttribute",
                        {
                            "ImageId": resource.id,
                            "LaunchPermission": {"Remove": [{"Group": "all"}]},
                        },
                        resource.region,
                    ),
                ),
            ),
            undo=_NOT_RECALLED,
        )
    attribute = {"SnapshotId": resource.id, "Attribute": "createVolumePermission"}
    return Recipe(
        steps=(
            look(
                "See who it's shared with: Group all is everyone.",
                Command("ec2", "DescribeSnapshotAttribute", attribute, resource.region),
            ),
            change(
                "Stop sharing it with everyone. Accounts it's shared with by number keep it.",
                Command(
                    "ec2",
                    "ModifySnapshotAttribute",
                    {**attribute, "OperationType": "remove", "GroupNames": ["all"]},
                    resource.region,
                ),
            ),
        ),
        undo=_NOT_RECALLED,
    )


def public_database_snapshot(finding: Finding) -> Recipe:
    resource = finding.resource
    which = "DBCluster" if "cluster" in resource.kind else "DB"
    snapshot = {f"{which}SnapshotIdentifier": resource.id}
    return Recipe(
        steps=(
            look(
                "See who can restore it: all is everyone.",
                Command("rds", f"Describe{which}SnapshotAttributes", snapshot, resource.region),
            ),
            change(
                "Stop sharing it with everyone. Accounts it's shared with by number keep it.",
                Command(
                    "rds",
                    f"Modify{which}SnapshotAttribute",
                    {**snapshot, "AttributeName": "restore", "ValuesToRemove": ["all"]},
                    resource.region,
                ),
            ),
        ),
        undo=_NOT_RECALLED,
    )


def public_database(finding: Finding) -> Recipe:
    database, region = finding.resource.id, finding.resource.region
    return Recipe(
        steps=(
            look(
                "Find its security groups, then who connects from outside: the database's own "
                "connection list, or VPC flow logs.",
                Command(
                    "rds",
                    "DescribeDBInstances",
                    {"DBInstanceIdentifier": database},
                    region,
                    query="DBInstances[].[Endpoint,VpcSecurityGroups]",
                ),
            ),
            change(
                "Turn public access off. Anything outside the VPC is cut off at once; its "
                "endpoint keeps its name and answers with the private address.",
                Command(
                    "rds",
                    "ModifyDBInstance",
                    {
                        "DBInstanceIdentifier": database,
                        "PubliclyAccessible": False,
                        "ApplyImmediately": True,
                    },
                    region,
                ),
            ),
        ),
        undo="The same command with --publicly-accessible.",
    )


def open_group(finding: Finding) -> Recipe:
    group, region = finding.resource.id, finding.resource.region
    return Recipe(
        steps=(
            look(
                "List its rules. The ones to replace allow 0.0.0.0/0 or ::/0.",
                Command(
                    "ec2",
                    "DescribeSecurityGroupRules",
                    {"Filters": [{"Name": "group-id", "Values": [group]}]},
                    region,
                    query="SecurityGroupRules[?!IsEgress]."
                    "[SecurityGroupRuleId,IpProtocol,FromPort,ToPort,CidrIpv4,CidrIpv6]",
                ),
            ),
            change(
                "Let in the addresses that need it, before shutting anyone out.",
                Command(
                    "ec2",
                    "AuthorizeSecurityGroupIngress",
                    {"GroupId": group},
                    region,
                    extra={"protocol": "tcp", "port": Fill("port"), "cidr": Fill("your-range")},
                ),
            ),
            change(
                "Remove the open rule. Connections already made may last until they close.",
                Command(
                    "ec2",
                    "RevokeSecurityGroupIngress",
                    {"GroupId": group, "SecurityGroupRuleIds": [Fill("rule-id")]},
                    region,
                ),
            ),
        ),
        undo="Add the rule back from what the first command printed.",
    )


def unused_password(finding: Finding) -> Recipe | None:
    if not finding.title.startswith("Unused"):
        # Somebody signs in with it. Giving them MFA takes them, not a command.
        return None
    user = {"UserName": finding.resource.id}
    return Recipe(
        steps=(
            look(
                "Check it still hasn't been used.",
                Command("iam", "GetUser", user, query="User.PasswordLastUsed"),
            ),
            change(
                "Delete the password. The user, its keys and its permissions stay.",
                Command("iam", "DeleteLoginProfile", user),
            ),
        ),
        undo="Give the user a new password with create-login-profile, and MFA this time.",
    )


def stale_key(finding: Finding) -> Recipe | None:
    key, user = finding.resource.id, finding.resource.name
    if not user:
        return None
    ours = {"UserName": user, "AccessKeyId": key}
    replace = (
        (
            change(
                "Make a second key and move whatever uses the old one over to it. This prints "
                "the secret, once: don't run it anywhere that's recorded.",
                Command("iam", "CreateAccessKey", {"UserName": user}),
            ),
        )
        if "not rotated" in finding.title
        else ()
    )
    return Recipe(
        steps=(
            look(
                "See when it was last used, and for what.",
                Command("iam", "GetAccessKeyLastUsed", {"AccessKeyId": key}),
            ),
            *replace,
            change(
                "Switch it off, and give it a week. Whatever still uses it will complain.",
                Command("iam", "UpdateAccessKey", {**ours, "Status": "Inactive"}),
            ),
            permanent(
                "A week later, delete it.",
                Command("iam", "DeleteAccessKey", ours),
            ),
        ),
        undo="Until it's deleted, the same command with --status Active. After that, none.",
    )


def encryption_default(finding: Finding) -> Recipe | None:
    if finding.resource.kind != "ec2:ebs-volumes":
        # A database is encrypted by moving to a copy: a project, not a command.
        return None
    region = finding.resource.region
    return Recipe(
        steps=(
            look(
                "Check whether the region encrypts new volumes. If it says true, there's nothing "
                "more to switch on: what's left is replacing the old volumes.",
                Command("ec2", "GetEbsEncryptionByDefault", {}, region),
            ),
            change(
                "Encrypt every new volume from now on. No existing volume changes.",
                Command("ec2", "EnableEbsEncryptionByDefault", {}, region),
            ),
        ),
        undo="The same command with disable-ebs-encryption-by-default.",
    )


def trail(finding: Finding) -> Recipe | None:
    resource = finding.resource
    if resource.kind == "cloudtrail:trail":
        name = {"Name": resource.arn or resource.id}
        return Recipe(
            steps=(
                look(
                    "See when it stopped. Look in the event history for StopLogging, and who.",
                    Command("cloudtrail", "GetTrailStatus", name, resource.region),
                ),
                change(
                    "Start it again.",
                    Command("cloudtrail", "StartLogging", name, resource.region),
                ),
            ),
            undo="stop-logging, though it's hard to think why.",
        )
    if resource.kind == "cloudtrail:region":
        return Recipe(
            steps=(
                look(
                    "Pick a trail to widen, and note its home region.",
                    Command("cloudtrail", "ListTrails", {}, resource.region),
                ),
                change(
                    "Make it record every region. One change covers every region reported.",
                    Command(
                        "cloudtrail",
                        "UpdateTrail",
                        {"Name": Fill("trail-arn"), "IsMultiRegionTrail": True},
                        Fill("home-region"),
                    ),
                ),
            ),
            undo="The same command with --no-is-multi-region-trail.",
        )
    return None


RECIPES: Recipes = {
    "alarms-that-notify-nobody": silent_alarm,
    "unwatched-resources": unwatched_database,
    "log-groups-kept-forever": endless_logs,
    "public-buckets": public_bucket,
    "public-snapshots": public_snapshot,
    "public-database-snapshots": public_database_snapshot,
    "public-databases": public_database,
    "open-security-groups": open_group,
    "console-users-without-mfa": unused_password,
    "stale-access-keys": stale_key,
    "unencrypted-storage": encryption_default,
    "trail-coverage": trail,
}
