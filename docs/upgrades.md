# The Upgrades Check

Three checks about what's running on a version AWS has stopped supporting:
databases, Kubernetes clusters and Lambda functions. This page is the full
reference: what each one looks at, what keeps it quiet, how the figures are
worked out, and where the dates come from.

Run it on its own:

```sh
preflight scan --modules upgrades --role-arn arn:aws:iam::123456789012:role/PreflightReadOnlyRole
```

Leave `--modules` off and it runs alongside the Cost, Observability,
Security, Reliability, Delivery and Bus Factor Checks. To see the checks and
the exact permissions each one needs, without an account:

```sh
preflight scan --modules upgrades --list-checks
```

## The checks

| Check | Looks for | Stays quiet when |
|---|---|---|
| `databases-past-support` | RDS and Aurora databases on a MySQL or PostgreSQL major version that's out of standard support, or has 120 days or less left | The engine is another one; RDS gives no end date for the version; the database is being created or deleted |
| `kubernetes-past-support` | EKS clusters on a Kubernetes version that's out of standard support, or has 120 days or less left | EKS doesn't list the version; the cluster is being created or deleted, or failed to create |
| `functions-on-retired-runtimes` | Lambda functions on a runtime AWS has retired, or will within 120 days | The function is a container image; the runtime is newer than [the table](#where-the-dates-come-from); it's tagged as not production |

### What happens on the last day

It depends on the service, and on a setting few people know they chose:

| | By default | With extended support switched off |
|---|---|---|
| RDS and Aurora | Charged by the vCPU for up to three years, then upgraded by AWS | Upgraded by AWS, with downtime |
| EKS | $0.60 an hour instead of $0.10 for a year, then upgraded by AWS | Control plane upgraded by AWS, nodes left behind |
| Lambda | Keeps running without patches. Later, its code and settings can't be changed | There's no such setting |

## Severity

| Finding | Severity |
|---|---|
| AWS is due to upgrade it by itself | High |
| Paying for extended support | Medium, or high from $100 a month |
| Extended support of a database ends within 120 days | High |
| Standard support ends within 30 days, or within 120 with extended support switched off | Medium |
| Standard support ends within 120 days | Low |
| A function that can't be changed | High |
| A function on a retired runtime | Medium |
| A function whose runtime is retired within 120 days | Low |

### Is it production?

A sandbox on an old version is nobody's emergency, but a surcharge on it is
as real as any other. So a database or a cluster [tagged as not
production](reliability.md#is-it-production) is left alone until it's past
standard support, and then reported like the rest. Lambda never charges
extra, so a function tagged that way is never reported.

## How the figures are worked out

Only a surcharge that's being paid now is counted as a saving. A version
that's still supported says what it's going to cost in its evidence, and
adds nothing to the total.

| | Per hour, on top of the usual price |
|---|---|
| RDS and Aurora, first two years | $0.10 for each vCPU |
| RDS and Aurora, third year | $0.20 for each vCPU ($0.10 for Aurora MySQL 2) |
| EKS | $0.50 for each cluster |

These are us-east-1 list prices, over 730 hours a month. For databases:

- vCPUs come from the instance class: a `large` has 2, an `xlarge` 4, a
  `2xlarge` 8.
- The standby of a Multi-AZ instance is charged for, so it's counted. So is
  every instance in a cluster, which is one finding.
- There's no figure for Aurora Serverless, which is billed for the capacity
  it used, or for a stopped database. The finding says so.

## Where the dates come from

RDS and EKS publish theirs through an API, so the scan asks, in each region
that has something to ask about. Lambda only publishes a web page, so its
dates are a table in
[`runtimes.py`](../src/preflight/modules/upgrades/runtimes.py), and each
finding says when it was last reviewed. AWS sometimes moves a date later, so
check [its page](https://docs.aws.amazon.com/lambda/latest/dg/lambda-runtimes.html)
before planning around one.

What it can't see: MariaDB, Oracle and SQL Server versions, ElastiCache and
OpenSearch, the version of EKS nodes and add-ons, what's inside a container
image, and the operating system on an instance.

## Silencing a finding

Tag the database, cluster or function `preflight:ignore`, or
[accept the finding](accepting.md) with a reason and a date. Accepting suits
an upgrade that's already planned: give it the date you mean to be done by.
For an Aurora cluster, tag its instances, since those are what the check reads.

## What the scan reads

| Permission | Used by |
|---|---|
| `sts:GetCallerIdentity` | Every scan, to show you which account it's about to read |
| `ec2:DescribeRegions` | Finding the regions to scan |
| `rds:DescribeDBInstances` | Each database's engine, version, class and tags |
| `rds:DescribeDBMajorEngineVersions` | When each major version leaves standard and extended support |
| `eks:ListClusters`, `eks:DescribeCluster` | Each cluster's version, upgrade policy and tags |
| `eks:DescribeClusterVersions` | When each Kubernetes version leaves standard and extended support |
| `lambda:ListFunctions` | Each function's name and runtime |
| `tag:GetResources` | `preflight:ignore`, environment and owner names for functions |

`lambda:ListFunctions` is worth knowing about: AWS returns each function's
environment variables along with its runtime, and there's no way to ask for
one without the other. Preflight keeps the name, ARN and runtime and drops
the rest as it reads. Nothing else reaches a finding, a report or an export.
If you'd rather it didn't make the call, take the action out of the role:
the check is reported as skipped and the others run.

A role deployed before this module needs updating. Until then its checks are
reported as skipped, naming what's missing.
