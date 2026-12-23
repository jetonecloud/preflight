"""What to run about the reliability, delivery and upgrades findings.

These change things that are in use, so the ones that restart or replace
something say so before the command. A finding that needs a decision first -
which image, which subnet, whose template - has no recipe.
"""

from __future__ import annotations

from preflight.core.findings import Finding
from preflight.runbook.commands import Command, Fill
from preflight.runbook.steps import Recipe, Recipes, Step, change, look, permanent

#: What the finding suggests, and a week is what most people wish they'd had.
BACKUP_DAYS = 7

#: Seconds before a new instance is judged. Too short, and a group replaces
#: instances for being slow to start.
HEALTH_GRACE_SECONDS = 300

#: The longest name a blue/green deployment can have.
DEPLOYMENT_NAME = 60


# --- reliability ------------------------------------------------------------


def no_backups(finding: Finding) -> Recipe:
    database, region = finding.resource.id, finding.resource.region
    return Recipe(
        steps=(
            change(
                "Take a snapshot today, so there's something to restore from while the rest waits.",
                Command(
                    "rds",
                    "CreateDBSnapshot",
                    {
                        "DBInstanceIdentifier": database,
                        "DBSnapshotIdentifier": f"{database}-first-backup",
                    },
                    region,
                ),
            ),
            change(
                f"Keep {BACKUP_DAYS} days of backups. Going from none to some restarts the "
                "database, so this waits for its maintenance window. To do it now, add "
                "--apply-immediately.",
                Command(
                    "rds",
                    "ModifyDBInstance",
                    {"DBInstanceIdentifier": database, "BackupRetentionPeriod": BACKUP_DAYS},
                    region,
                ),
            ),
        ),
        undo="Set the retention back to 0, which deletes the backups and restarts it again.",
    )


def no_standby(finding: Finding) -> Recipe | None:
    if finding.resource.kind != "rds:db":
        # A cluster needs another instance, and only you know how big.
        return None
    database, region = finding.resource.id, finding.resource.region
    return Recipe(
        steps=(
            look(
                "See when its maintenance window is.",
                Command(
                    "rds",
                    "DescribeDBInstances",
                    {"DBInstanceIdentifier": database},
                    region,
                    query="DBInstances[].[DBInstanceClass,MultiAZ,PreferredMaintenanceWindow]",
                ),
            ),
            change(
                "Add a standby in that window. It doesn't take the database down, but writes can "
                "be slower while it's made. It roughly doubles what the instance costs.",
                Command(
                    "rds",
                    "ModifyDBInstance",
                    {"DBInstanceIdentifier": database, "MultiAZ": True},
                    region,
                ),
            ),
        ),
        undo="The same command with --no-multi-az.",
    )


def single_task(finding: Finding) -> Recipe | None:
    cluster, _, service = finding.resource.id.partition("/")
    if not service or "at least two tasks" not in finding.recommendation.lower():
        return None
    region = finding.resource.region
    return Recipe(
        steps=(
            look(
                "Check it can run twice: a service that holds a lock or a volume may not. Look "
                "for a scaling policy as well, which would set the count back.",
                Command(
                    "ecs",
                    "DescribeServices",
                    {"cluster": cluster, "services": [service]},
                    region,
                    query="services[].[desiredCount,taskDefinition,networkConfiguration]",
                ),
            ),
            change(
                "Run two tasks.",
                Command(
                    "ecs",
                    "UpdateService",
                    {"cluster": cluster, "service": service, "desiredCount": 2},
                    region,
                ),
            ),
        ),
        undo="The same command with --desired-count 1.",
    )


def group_that_cant_heal(finding: Finding) -> Recipe | None:
    group, region = finding.resource.id, finding.resource.region
    # The advice lists every problem the group has. The title is only the worst.
    advice = finding.recommendation.lower()
    steps: list[Step] = []
    undo: list[str] = []
    if "resume the suspended processes" in advice:
        steps += [
            look(
                "See what's suspended, and why. If somebody is still debugging, ask them first.",
                Command(
                    "autoscaling",
                    "DescribeAutoScalingGroups",
                    {"AutoScalingGroupNames": [group]},
                    region,
                    query="AutoScalingGroups[].SuspendedProcesses",
                ),
            ),
            change(
                "Resume all of them. Unhealthy instances are replaced within minutes.",
                Command("autoscaling", "ResumeProcesses", {"AutoScalingGroupName": group}, region),
            ),
        ]
        undo.append("suspend-processes, naming the ones the first command listed.")
    if "health check type to elb" in advice:
        steps += [
            look(
                "Check every target is healthy now. The group replaces any that isn't.",
                Command(
                    "autoscaling",
                    "DescribeAutoScalingInstances",
                    {},
                    region,
                    query="AutoScalingInstances[].[AutoScalingGroupName,InstanceId,HealthStatus]",
                ),
            ),
            change(
                "Believe the load balancer about which instances work. Raise the grace period if "
                "they take over five minutes to start.",
                Command(
                    "autoscaling",
                    "UpdateAutoScalingGroup",
                    {
                        "AutoScalingGroupName": group,
                        "HealthCheckType": "ELB",
                        "HealthCheckGracePeriod": HEALTH_GRACE_SECONDS,
                    },
                    region,
                ),
            ),
        ]
        undo.append("The update command with --health-check-type EC2.")
    return Recipe(tuple(steps), " ".join(undo)) if steps else None


# --- delivery ---------------------------------------------------------------


def stuck_stack(finding: Finding) -> Recipe | None:
    stack, region = {"StackName": finding.resource.id}, finding.resource.region
    if "continue the rollback" not in finding.recommendation.lower():
        return None
    return Recipe(
        steps=(
            look(
                "Find what the rollback stopped on, and put that right first.",
                Command(
                    "cloudformation",
                    "DescribeStackEvents",
                    stack,
                    region,
                    extra={"max-items": 30},
                    query="StackEvents[?contains(ResourceStatus,'FAILED')]."
                    "[Timestamp,LogicalResourceId,ResourceStatusReason]",
                ),
            ),
            change(
                "Carry on rolling back. If one resource can't be put right, add "
                "--resources-to-skip with its logical ID.",
                Command("cloudformation", "ContinueUpdateRollback", stack, region),
            ),
            look(
                "Wait for it to finish. Then deploy again.",
                Command("cloudformation", "stack_rollback_complete", stack, region, wait=True),
            ),
        ),
        undo="Nothing to undo: the stack goes back to its last working version.",
    )


# --- upgrades ---------------------------------------------------------------


def old_database(finding: Finding) -> Recipe | None:
    resource = finding.resource
    if not resource.arn:
        return None
    if resource.kind == "rds:cluster":
        snapshot = Command(
            "rds",
            "CreateDBClusterSnapshot",
            {
                "DBClusterIdentifier": resource.id,
                "DBClusterSnapshotIdentifier": f"{resource.id}-before-upgrade",
            },
            resource.region,
        )
    else:
        snapshot = Command(
            "rds",
            "CreateDBSnapshot",
            {
                "DBInstanceIdentifier": resource.id,
                "DBSnapshotIdentifier": f"{resource.id}-before-upgrade",
            },
            resource.region,
        )
    name = f"{resource.id[: DEPLOYMENT_NAME - len('-upgrade')].rstrip('-')}-upgrade"
    return Recipe(
        steps=(
            change("Take a snapshot.", snapshot),
            change(
                "Make an upgraded copy that follows the real one. It needs automated backups on, "
                "and is billed like a second database. Custom parameter groups need one for the "
                "new version, named with --target-db-parameter-group-name.",
                Command(
                    "rds",
                    "CreateBlueGreenDeployment",
                    {
                        "BlueGreenDeploymentName": name,
                        "Source": resource.arn,
                        "TargetEngineVersion": Fill("new-version"),
                    },
                    resource.region,
                ),
            ),
            look(
                "Watch for it to become AVAILABLE, then test the application against the copy.",
                Command(
                    "rds",
                    "DescribeBlueGreenDeployments",
                    {},
                    resource.region,
                    query="BlueGreenDeployments[].[BlueGreenDeploymentIdentifier,"
                    "BlueGreenDeploymentName,Status]",
                ),
            ),
            permanent(
                "Switch over. Connections drop for about a minute, and writes from then on "
                "aren't copied back.",
                Command(
                    "rds",
                    "SwitchoverBlueGreenDeployment",
                    {"BlueGreenDeploymentIdentifier": Fill("deployment-id")},
                    resource.region,
                ),
            ),
        ),
        undo="Until the switch, delete the deployment. After it, the old database is still there "
        "with -old1 on its name, without anything written since. Delete it when you're "
        "sure, or both are billed.",
    )


def old_cluster(finding: Finding) -> Recipe:
    cluster, region = finding.resource.id, finding.resource.region
    return Recipe(
        steps=(
            look(
                "See what the next version would break. Clear anything that isn't PASSING.",
                Command(
                    "eks",
                    "ListInsights",
                    {"clusterName": cluster},
                    region,
                    query="insights[].[name,kubernetesVersion,insightStatus.status]",
                ),
            ),
            permanent(
                "Upgrade the control plane by one minor version. Repeat from the top for each.",
                Command(
                    "eks",
                    "UpdateClusterVersion",
                    {"name": cluster},
                    region,
                    # `version` in the API: the CLI has its own --version.
                    extra={"kubernetes-version": Fill("next-version")},
                ),
            ),
            look(
                "Wait for it. Then upgrade the add-ons and nodes to match.",
                Command("eks", "cluster_active", {"name": cluster}, region, wait=True),
            ),
        ),
        undo="Don't plan on one. Try it on a cluster that doesn't matter first.",
    )


def old_function(finding: Finding) -> Recipe:
    function, region = {"FunctionName": finding.resource.id}, finding.resource.region
    return Recipe(
        steps=(
            look(
                "Note its runtime and architecture. Only those are shown: the full answer "
                "includes its environment variables.",
                Command(
                    "lambda",
                    "GetFunctionConfiguration",
                    function,
                    region,
                    query="[Runtime,Architectures,Handler,Layers[].Arn]",
                ),
            ),
            permanent(
                "Change the runtime, once the code has been tested on it. Callers get the new "
                "one at once.",
                Command(
                    "lambda",
                    "UpdateFunctionConfiguration",
                    {**function, "Runtime": Fill("new-runtime")},
                    region,
                ),
            ),
            look(
                "Wait for the change, then send it a real event.",
                Command("lambda", "function_updated_v2", function, region, wait=True),
            ),
        ),
        undo="The same command with the old runtime, but only while Lambda still accepts it. "
        "For one that can no longer be updated, there's no way back.",
    )


RECIPES: Recipes = {
    "databases-without-backups": no_backups,
    "single-az-databases": no_standby,
    "ecs-services-at-risk": single_task,
    "autoscaling-groups-that-cant-heal": group_that_cant_heal,
    "cloudformation-stacks-at-risk": stuck_stack,
    "databases-past-support": old_database,
    "kubernetes-past-support": old_cluster,
    "functions-on-retired-runtimes": old_function,
}
