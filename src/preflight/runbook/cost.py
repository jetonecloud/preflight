"""What to run about the cost findings.

Nearly all of these end in deleting something, so nearly all of them start
by looking at it and taking a copy. Where a copy isn't possible, the undo
says what's lost.
"""

from __future__ import annotations

from preflight.core.findings import Finding
from preflight.runbook.commands import Command, Fill
from preflight.runbook.steps import Recipe, Recipes, change, look, permanent


def unattached_volume(finding: Finding) -> Recipe:
    volume, region = finding.resource.id, finding.resource.region
    return Recipe(
        steps=(
            look(
                "Check it's still attached to nothing: the state should be available.",
                Command(
                    "ec2",
                    "DescribeVolumes",
                    {"VolumeIds": [volume]},
                    region,
                    query="Volumes[].[State,Size,CreateTime,Attachments]",
                ),
            ),
            change(
                "Take a snapshot, unless you're sure nothing on it matters.",
                Command(
                    "ec2",
                    "CreateSnapshot",
                    {"VolumeId": volume, "Description": f"Before deleting {volume}"},
                    region,
                ),
            ),
            look(
                "Wait for the snapshot to finish. On a big disk this can time out; run it again.",
                Command(
                    "ec2",
                    "snapshot_completed",
                    # By ID: an older snapshot of the same volume has finished too.
                    {"SnapshotIds": [Fill("snapshot-id")]},
                    region,
                    wait=True,
                ),
            ),
            permanent(
                "Delete the volume.",
                Command("ec2", "DeleteVolume", {"VolumeId": volume}, region),
            ),
        ),
        undo="Create a volume from the snapshot. It will have a new ID.",
    )


def unassociated_ip(finding: Finding) -> Recipe | None:
    allocation, region = finding.resource.id, finding.resource.region
    if not allocation.startswith("eipalloc-"):
        return None
    return Recipe(
        steps=(
            look(
                "Check nothing is using it: there should be no AssociationId. Then check your "
                "DNS and any allowlist for the address itself.",
                Command("ec2", "DescribeAddresses", {"AllocationIds": [allocation]}, region),
            ),
            permanent(
                "Release it.",
                Command("ec2", "ReleaseAddress", {"AllocationId": allocation}, region),
            ),
        ),
        undo="None to count on. The address goes back to AWS, and somebody else may be given it.",
    )


def gp2_volumes(finding: Finding) -> Recipe:
    region = finding.resource.region
    volume = {"VolumeId": Fill("volume-id"), "VolumeType": "gp3"}
    return Recipe(
        steps=(
            look(
                "List the gp2 volumes in use, with their sizes. Leave out any attached to an "
                "instance you're about to delete.",
                Command(
                    "ec2",
                    "DescribeVolumes",
                    {
                        "Filters": [
                            {"Name": "volume-type", "Values": ["gp2"]},
                            {"Name": "status", "Values": ["in-use"]},
                        ]
                    },
                    region,
                    query="Volumes[].[VolumeId,Size,Attachments[0].InstanceId]",
                ),
            ),
            change(
                "For each one of 170 GB or less. It stays attached and in use throughout.",
                Command("ec2", "ModifyVolume", volume, region),
            ),
            change(
                "For each bigger one, so it's as fast as it was: three IOPS for every GB, but "
                "no fewer than 3000 and no more than 16000.",
                Command(
                    "ec2",
                    "ModifyVolume",
                    {**volume, "Throughput": 250},
                    region,
                    extra={"iops": Fill("iops")},
                ),
            ),
            look(
                "Watch them finish. A big disk can take hours, and works normally meanwhile.",
                Command(
                    "ec2",
                    "DescribeVolumesModifications",
                    {},
                    region,
                    query="VolumesModifications[].[VolumeId,TargetVolumeType,"
                    "ModificationState,Progress]",
                ),
            ),
        ),
        undo="Change the type back to gp2 the same way. AWS limits how often a volume can be "
        "changed, so that may have to wait some hours.",
    )


def idle_nat_gateway(finding: Finding) -> Recipe:
    gateway, region = finding.resource.id, finding.resource.region
    return Recipe(
        steps=(
            look(
                "See which route tables still send traffic to it, and which subnets those serve.",
                Command(
                    "ec2",
                    "DescribeRouteTables",
                    {"Filters": [{"Name": "route.nat-gateway-id", "Values": [gateway]}]},
                    region,
                    query="RouteTables[].[RouteTableId,Associations[].SubnetId]",
                ),
            ),
            look(
                "Note the allocation ID of its Elastic IP, which outlives it.",
                Command(
                    "ec2",
                    "DescribeNatGateways",
                    {"NatGatewayIds": [gateway]},
                    region,
                    query="NatGateways[].NatGatewayAddresses[].[AllocationId,PublicIp]",
                ),
            ),
            permanent(
                "Delete the gateway. Routes to it stay behind and stop working.",
                Command("ec2", "DeleteNatGateway", {"NatGatewayId": gateway}, region),
            ),
            look(
                "Wait until it's gone.",
                Command(
                    "ec2", "nat_gateway_deleted", {"NatGatewayIds": [gateway]}, region, wait=True
                ),
            ),
            permanent(
                "Release its Elastic IP, or it's billed on its own from now on.",
                Command("ec2", "ReleaseAddress", {"AllocationId": Fill("allocation-id")}, region),
            ),
        ),
        undo="Create a new gateway and point the routes at it. The public address will be "
        "different, unless you keep the Elastic IP.",
    )


def idle_load_balancer(finding: Finding) -> Recipe | None:
    resource = finding.resource
    undo = "Create it again. Its DNS name will be different, so anything pointing at it must move."
    if resource.kind == "elb:classic":
        return Recipe(
            steps=(
                look(
                    "Check it still has no instances, and look for its DNS name in your DNS.",
                    Command(
                        "elb",
                        "DescribeLoadBalancers",
                        {"LoadBalancerNames": [resource.id]},
                        resource.region,
                        query="LoadBalancerDescriptions[].[DNSName,Instances]",
                    ),
                ),
                permanent(
                    "Delete it.",
                    Command(
                        "elb",
                        "DeleteLoadBalancer",
                        {"LoadBalancerName": resource.id},
                        resource.region,
                    ),
                ),
            ),
            undo=undo,
        )
    if not resource.arn:
        return None
    return Recipe(
        steps=(
            look(
                "Look for its DNS name in your DNS before anything else.",
                Command(
                    "elbv2",
                    "DescribeLoadBalancers",
                    {"LoadBalancerArns": [resource.arn]},
                    resource.region,
                    query="LoadBalancers[].[DNSName,State.Code]",
                ),
            ),
            look(
                "Note its target groups. They aren't deleted with it, and cost nothing.",
                Command(
                    "elbv2",
                    "DescribeTargetGroups",
                    {"LoadBalancerArn": resource.arn},
                    resource.region,
                    query="TargetGroups[].TargetGroupArn",
                ),
            ),
            permanent(
                "Delete it and its listeners. This is refused if deletion protection is on.",
                Command(
                    "elbv2",
                    "DeleteLoadBalancer",
                    {"LoadBalancerArn": resource.arn},
                    resource.region,
                ),
            ),
        ),
        undo=undo,
    )


def long_stopped_instance(finding: Finding) -> Recipe:
    instance, region = finding.resource.id, finding.resource.region
    image = f"before-terminating-{instance}"
    return Recipe(
        steps=(
            look(
                "Check it's still stopped, and which disks are deleted along with it.",
                Command(
                    "ec2",
                    "DescribeInstances",
                    {"InstanceIds": [instance]},
                    region,
                    query="Reservations[].Instances[].[State.Name,"
                    "BlockDeviceMappings[].Ebs.[VolumeId,DeleteOnTermination]]",
                ),
            ),
            change(
                "Make an image of it, unless you're sure nobody would miss it.",
                Command("ec2", "CreateImage", {"InstanceId": instance, "Name": image}, region),
            ),
            look(
                "Wait for the image. On big disks this can time out; run it again.",
                Command(
                    "ec2",
                    "image_available",
                    {"Owners": ["self"], "Filters": [{"Name": "name", "Values": [image]}]},
                    region,
                    wait=True,
                ),
            ),
            permanent(
                "Terminate it. Any disk not marked to go with it is left behind and still billed.",
                Command("ec2", "TerminateInstances", {"InstanceIds": [instance]}, region),
            ),
        ),
        undo="Launch an instance from the image. It will have a new ID and private address.",
    )


def stopped_database(finding: Finding) -> Recipe | None:
    database, region = finding.resource.id, finding.resource.region
    if "aurora" in finding.title.lower():
        # An Aurora instance isn't snapshotted or deleted on its own.
        return None
    return Recipe(
        steps=(
            change(
                "Start it: a last snapshot needs it running.",
                Command("rds", "StartDBInstance", {"DBInstanceIdentifier": database}, region),
            ),
            look(
                "Wait until it's up.",
                Command(
                    "rds",
                    "db_instance_available",
                    {"DBInstanceIdentifier": database},
                    region,
                    wait=True,
                ),
            ),
            permanent(
                "Delete it, keeping a last snapshot. Its automated backups go with it.",
                Command(
                    "rds",
                    "DeleteDBInstance",
                    {
                        "DBInstanceIdentifier": database,
                        "SkipFinalSnapshot": False,
                        "FinalDBSnapshotIdentifier": f"{database}-final",
                    },
                    region,
                ),
            ),
        ),
        undo="Restore the final snapshot, under the same name if you like. To keep the database "
        "instead, stop after the first command.",
    )


def idle_database(finding: Finding) -> Recipe:
    database, region = finding.resource.id, finding.resource.region
    return Recipe(
        steps=(
            look(
                "Check what it is, when it was made, and whether deletion protection is on. If "
                "it is, somebody meant it to stay: ask them.",
                Command(
                    "rds",
                    "DescribeDBInstances",
                    {"DBInstanceIdentifier": database},
                    region,
                    query="DBInstances[].[DBInstanceStatus,InstanceCreateTime,DeletionProtection,"
                    "TagList]",
                ),
            ),
            permanent(
                "Delete it, keeping a last snapshot. Its automated backups go with it.",
                Command(
                    "rds",
                    "DeleteDBInstance",
                    {
                        "DBInstanceIdentifier": database,
                        "SkipFinalSnapshot": False,
                        "FinalDBSnapshotIdentifier": f"{database}-final",
                    },
                    region,
                ),
            ),
            look(
                "Check the snapshot finished before you forget about the database.",
                Command(
                    "rds",
                    "db_snapshot_available",
                    {"DBSnapshotIdentifier": f"{database}-final"},
                    region,
                    wait=True,
                ),
            ),
        ),
        undo="Restore the final snapshot, under the same name if you like: then its address is "
        "the same too.",
    )


def old_snapshot(finding: Finding) -> Recipe:
    snapshot, region = finding.resource.id, finding.resource.region
    return Recipe(
        steps=(
            look(
                "Read its description and tags for a reason to keep it.",
                Command("ec2", "DescribeSnapshots", {"SnapshotIds": [snapshot]}, region),
            ),
            permanent(
                "Delete it. This is refused if an image still uses it.",
                Command("ec2", "DeleteSnapshot", {"SnapshotId": snapshot}, region),
            ),
        ),
        undo="None, unless the region has a Recycle Bin rule for snapshots.",
    )


def old_database_snapshot(finding: Finding) -> Recipe:
    snapshot, region = finding.resource.id, finding.resource.region
    return Recipe(
        steps=(
            look(
                "Check what it's a snapshot of, and that a newer one exists if you need one.",
                Command("rds", "DescribeDBSnapshots", {"DBSnapshotIdentifier": snapshot}, region),
            ),
            permanent(
                "Delete it.",
                Command("rds", "DeleteDBSnapshot", {"DBSnapshotIdentifier": snapshot}, region),
            ),
        ),
        undo="None.",
    )


def oversized_instance(finding: Finding) -> Recipe:
    instance, region = finding.resource.id, finding.resource.region
    ids = {"InstanceIds": [instance]}
    return Recipe(
        steps=(
            look(
                "Note its type, and whether an Auto Scaling group owns it. If one does, change "
                "the group's launch template instead.",
                Command(
                    "ec2",
                    "DescribeInstances",
                    ids,
                    region,
                    query="Reservations[].Instances[].[InstanceType,RootDeviceType,Tags]",
                ),
            ),
            change(
                "Stop it. It's down from here until the last step, and loses its public address "
                "unless that's an Elastic IP.",
                Command("ec2", "StopInstances", ids, region),
            ),
            look(
                "Wait until it has stopped.",
                Command("ec2", "instance_stopped", ids, region, wait=True),
            ),
            change(
                "Change its type.",
                Command(
                    "ec2",
                    "ModifyInstanceAttribute",
                    {
                        "InstanceId": instance,
                        "InstanceType": {"Value": Fill("smaller-type")},
                    },
                    region,
                ),
            ),
            change("Start it again.", Command("ec2", "StartInstances", ids, region)),
        ),
        undo="The same steps, with the type it had before.",
    )


RECIPES: Recipes = {
    "unattached-ebs-volumes": unattached_volume,
    "unassociated-public-ips": unassociated_ip,
    "gp2-volumes": gp2_volumes,
    "idle-nat-gateways": idle_nat_gateway,
    "idle-load-balancers": idle_load_balancer,
    "long-stopped-instances": long_stopped_instance,
    "stopped-databases": stopped_database,
    "idle-databases": idle_database,
    "old-snapshots": old_snapshot,
    "old-database-snapshots": old_database_snapshot,
    "oversized-instances": oversized_instance,
}
