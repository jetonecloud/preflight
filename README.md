# Preflight

Preflight audits your AWS account and tells you what's worth fixing: cost,
security, reliability, monitoring, deploys, versions AWS has stopped
supporting, and how much depends on one or two people.

It's read-only and runs on your own machine. Your AWS credentials stay there.

![`preflight demo` run in a terminal, showing the checks running and the cost report](docs/assets/demo.gif)

## Getting started

```sh
curl -fsSL https://jetonecloud.com/preflight | sh
preflight demo     # see a sample report, no account needed
```

`pipx`, `uv`, Homebrew and Docker also work. See
[`docs/installation.md`](docs/installation.md), or
[run it from CloudShell](docs/cloudshell.md).

## Scanning your account

1. Generate a read-only role. This makes no AWS calls:

   ```sh
   preflight scan --modules cost --save
   ```

2. Deploy the CloudFormation template it writes, and copy the `RoleArn`
   output.

3. Log in as usual and scan:

   ```sh
   preflight scan --role-arn arn:aws:iam::123456789012:role/PreflightReadOnlyRole
   ```

Preflight lists every call it will make and asks first. Don't want a role?
Use `--profile my-profile` or `--current`.

Got several accounts? List them in a file. You get a report for each and one
overview: the total, where to start, and what's wrong in more than one place.
See [`docs/accounts.md`](docs/accounts.md).

```sh
preflight scan --accounts accounts.toml
```

## Reports

The report shows in the terminal by default. Add `--pdf` for a PDF, or
`--html` for a web page you can search and filter, or `--markdown` for a copy
to paste into an issue or a ticket. A JSON export is
written alongside, and a report can be made from it again later,
without another scan. See [`docs/reopening.md`](docs/reopening.md).

```sh
preflight report --pdf             # the last scan, as a PDF
preflight report --pdf --redact    # ... with account and resource IDs hidden
preflight report --html            # ... as a page to open in a browser
preflight report --markdown        # the last scan, as Markdown for an issue or a ticket
```

After fixing things, scan again and compare:

```sh
preflight diff                  # the last two scans
preflight diff --fail-on-new    # exit 1 if anything new turned up, for CI
preflight history               # every scan: what's open longest, what came back
```

See [`docs/compare.md`](docs/compare.md) and [`docs/history.md`](docs/history.md).

For the AWS commands that would fix what it found, ask for a runbook.
Preflight runs none of them. You do, one at a time, and each says whether it
can be undone:

```sh
preflight runbook                   # everything the last scan left open
preflight runbook 'cost/*'          # only the cost findings
preflight runbook --severity high   # only the worst
```

See [`docs/runbook.md`](docs/runbook.md).

Keeping something on purpose? Accept it, with a reason. It stays in the
report under *Accepted* and out of the totals, until the date you give it:

```sh
preflight accept                # what's accepted, and what the last scan left open
preflight accept app-prod-before-v2-cutover --reason "Rollback point for v2" --days 90
```

See [`docs/accepting.md`](docs/accepting.md). Other useful flags:

```sh
preflight scan --list-checks                    # every check and what it needs
preflight scan --role-arn <arn> --modules cost  # one module only
preflight scan --role-arn <arn> --redact        # hide account and resource IDs
```

## What it checks

| Module | Looks for | Details |
|---|---|---|
| Cost | Unused volumes, IPs, NAT gateways, load balancers and snapshots, databases nobody connects to, gp2 disks, oversized instances | [`docs/cost-check.md`](docs/cost-check.md) |
| Observability | Alarms that notify nobody, unwatched databases, logs kept forever | [`docs/observability.md`](docs/observability.md) |
| Security | Root without MFA, public buckets, snapshots and databases, open security groups, stale keys, unencrypted data, CloudTrail gaps | [`docs/security.md`](docs/security.md) |
| Reliability | Databases with no backup or standby, services one failure from down, certificates about to expire | [`docs/reliability.md`](docs/reliability.md) |
| Delivery | Stuck or drifted stacks, `:latest` image tags, instances you couldn't relaunch | [`docs/delivery.md`](docs/delivery.md) |
| Bus factor | Changes from one or two people, a single admin, resources with no owner | [`docs/bus-factor.md`](docs/bus-factor.md) |
| Upgrades | Databases and Kubernetes clusters billed for extended support, Lambda functions on retired runtimes | [`docs/upgrades.md`](docs/upgrades.md) |

Cost findings show their arithmetic so you can check each figure. Tag a
resource `preflight:ignore` to silence it, or
[accept the finding](docs/accepting.md) if you can't tag it or want the
decision to carry a reason and a date.

## Permissions and your data

[`iam/policy.json`](iam/policy.json) uses only `Get`, `List` and `Describe`
actions plus `cloudtrail:LookupEvents`, with no wildcards. If a permission is
missing, the check is reported as skipped.

No telemetry and no uploads. See [`SECURITY.md`](SECURITY.md).

## More

[CONTRIBUTING.md](CONTRIBUTING.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) ·
Apache-2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE).

Maintained by [Jet1](https://jetonecloud.com), a managed DevOps team.
[Book a 20-minute call](https://jetonecloud.com/book).
