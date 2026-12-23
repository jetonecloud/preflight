# The Bus Factor Check

Three checks about how much of the account depends on one or two people:
who has been changing it by hand, who could step in if they couldn't, and
whether anything says whose each resource is. This page is the full
reference: what each one looks at, what keeps it quiet, and what it can't
see.

Run it on its own:

```sh
preflight scan --modules bus-factor --role-arn arn:aws:iam::123456789012:role/PreflightReadOnlyRole
```

Leave `--modules` off and it runs alongside the Cost, Observability,
Security, Reliability, Delivery and Upgrades Checks. To see the checks and the exact
permissions each one needs, without an account:

```sh
preflight scan --modules bus-factor --list-checks
```

## The checks

| Check | Looks for | Stays quiet when |
|---|---|---|
| `changes-from-few-people` | One or two people behind 90% of the changes made by hand in the last month | Fewer than 20 changes were made by people; three or more people share the work |
| `admins-one-or-many` | A single IAM user holding `AdministratorAccess`, or more than five | Any role holds the policy (Identity Center or otherwise); nobody holds it at all |
| `resources-without-owners` | Tagged resources with no `Owner`, `Team` or `Contact` tag, or anything like one | The resource belongs to a CloudFormation stack, is tagged as not production, or is ignored; an account with no owner tags at all has fewer than 10 tagged resources |

None of these comes with a dollar figure. They're account-wide, so each
produces at most one finding, reported against `global`. Every threshold
above is a constant at the top of the file that implements the check, under
[`src/preflight/modules/bus_factor/`](../src/preflight/modules/bus_factor/).

### Changes that come from one or two people

CloudTrail's event history keeps every management event - every create,
update and delete - for ninety days, in every account, whether or not a
trail was ever set up. The check asks it for the writes from the last 30
days (or `--days`, if that's longer, up to 90) in each scanned region, and
counts who made them.

The hard part is telling a person from a pipeline. The check goes by what
the record says about the session:

| Who | Counted as |
|---|---|
| The root user | A person - and one who shouldn't be doing day-to-day work, which the finding says |
| A session from IAM Identity Center (an `AWSReservedSSO_` role) | A person, named by the session: their Identity Center username |
| Any session that started in the console | A person, named by the session |
| An IAM user with a console password | A person |
| An IAM user with only access keys | Automation |
| Any other role | Automation: CI, a Lambda, a deploy tool |

Not counted at all: anything AWS did on someone's behalf (the record has
`invokedBy`), calls that failed, and signing in, switching roles or fetching
tokens (`signin`, `sts` and the Identity Center portal), which are writes to
CloudTrail but change nothing.

The people who between them made 90% of the changes are the ones the account
depends on. One of them is medium severity; two is low. Three or more and
there's nothing to report. Under 20 changes by hand there's no pattern
either, and an account mostly changed by its pipeline is doing the right
thing: the finding mentions automation's changes but never counts them
against anyone.

Findings are medium confidence. Event history only holds management events,
so work in S3 objects, DynamoDB items or a database doesn't appear; and a
pipeline that runs with a person's own credentials looks like that person.

LookupEvents answers fifty events a request, two requests a second, so the
check reads the most recent 1,000 changes in each region and stops. That's
plenty to say who makes them; when a region hits the limit, the finding says
it was sampled. Global services such as IAM record their events in
us-east-1, so leaving that region out of `--region` leaves them out here.

### One admin, or too many

Two people who can administer the account is the place to start. One, and
the account is locked the day that person leaves, loses a phone, or is
asleep during an incident - root can get back in, but root's inbox and MFA
device are usually also theirs. A dozen, and nobody can say who changed what.

The check asks IAM who holds AWS's own `AdministratorAccess` policy:
directly, through a group (whose members it reads), or as a role.

| Finding | Severity | Confidence |
|---|---|---|
| One IAM user holds it, and no role does | Medium | Medium |
| More than five IAM users hold it | Low | High |

A lone admin's finding says how they hold it, and whether they have a
console password - an admin user with only keys is probably a pipeline, in
which case no person can administer the account but root.

What keeps it quiet:

- **Any role holding the policy.** Identity Center gives people admin rights
  through `AWSReservedSSO_` roles, and IAM can't see who's assigned to a
  permission set. A break-glass role may be assumed by several people. Either
  way, the account may not be one admin short, so the check doesn't say it is.
- **Nobody holding it.** Then admin rights come from a policy of the
  account's own, and the check doesn't try to judge which custom policies
  amount to admin.

That's why the lone-admin finding is medium confidence, and says to check for
an equivalent before acting on it.

### Resources with no owner

The question an incident asks first is "whose is this?", and the account
only knows if someone wrote it down - usually as a tag. The check reads the
tagging API in every scanned region and looks for a tag that names an owner.
Any key containing `owner` counts (`Owner`, `OwnerEmail`, `technical-owner`),
as do `Team`, `Contact`, `Maintainer`, `Squad`, `CreatedBy` and `Creator`, in
any case and with any separator. An empty value doesn't count.

Two findings are possible, both account-wide:

- **Some resources follow the convention and some don't.** The finding says
  how many name an owner and with which tag, how many don't, a breakdown by
  type, and the first five by name.
- **Nothing in the account names an owner**, out of at least 10 tagged
  resources.

Either is low severity, and medium when a resource tagged production is
among the unowned. Confidence is high: the tags are there or they aren't.

Left out: anything a CloudFormation stack manages (the stack and its template
are a record of who made it; the finding says how many), anything tagged as
not production, and anything tagged `preflight:ignore`.

The tagging API only returns resources that are or have been tagged. A
resource that has never had a single tag is invisible to it, so the count is
a floor, and the finding says so.

## Silencing a finding

These findings are about the account rather than a resource, so there's
nothing to tag `preflight:ignore` for the first two. If a one-person account
is exactly what you mean to have, [accept the finding](accepting.md): it
stays in the report under its reason, out of the totals, and can come back
on a date.

```sh
preflight accept admins-one-or-many --reason "One-person company until the seed round." --days 180
```

For resources with no owner, tag the
resources `preflight:ignore`, or with an environment that isn't production
(`Environment=dev`, `staging` and the like: the same tags and values the
[Reliability Check](reliability.md#is-it-production) reads).

## People in the report

These findings name people: IAM user names, and Identity Center usernames,
which are usually email addresses. `--redact` replaces email addresses with a
stable pseudonym (`person-1`), like any identifier. A plain IAM user name
such as `maya` isn't recognisable as one and stays.

## What the scan reads

| Permission | Used by |
|---|---|
| `sts:GetCallerIdentity` | Every scan, to show you which account it's about to read |
| `ec2:DescribeRegions` | Finding the regions to scan |
| `cloudtrail:LookupEvents` | The last month's writes, for who made them |
| `iam:GetLoginProfile` | Whether an IAM user has a console password, and so is a person |
| `iam:ListEntitiesForPolicy` | Who holds `AdministratorAccess` |
| `iam:GetGroup` | Who's in a group that holds it |
| `tag:GetResources` | Each resource's tags |

`cloudtrail:LookupEvents` is the one action in the role not named `Get`,
`List` or `Describe`. It's a read - a query over the event history - and it's
the single named exception in [`core/iam.py`](../src/preflight/core/iam.py)
and the policy check. Each event record it returns carries the full request
parameters; the check reads only who made the change, whether it failed, and
which service it was, and nothing else from the record reaches the report or
the JSON.

Shipping this module added `iam:ListEntitiesForPolicy` and `iam:GetGroup` to
[`iam/policy.json`](../iam/policy.json) and removed three actions the planned
module had declared and nothing calls: `iam:ListRoles`, `iam:ListPolicies`
and `s3:GetBucketTagging` (the tagging API already covers buckets). A role
generated for Bus factor alone gets only the actions above.
