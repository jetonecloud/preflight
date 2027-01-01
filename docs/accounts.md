# Scanning several accounts

Most companies have more than one AWS account: production, staging, shared
services, the one somebody opened for a demo. List them in a file and
Preflight reads them all in one run, writes a report for each, and prints
one overview of what they add up to.

```sh
preflight scan --accounts accounts.toml
```

## The file

```toml
[[account]]
name = "production"
role_arn = "arn:aws:iam::111111111111:role/PreflightReadOnlyRole"
accept_file = "production.toml"

[[account]]
name = "staging"
profile = "acme-staging"
regions = ["us-east-1"]
```

| Key | |
|---|---|
| `name` | Required. What the account is called in the overview and its report |
| `role_arn` | The read-only role to assume in that account |
| `profile` | An AWS profile. On its own, the scan runs as it; with a `role_arn`, it's what assumes the role |
| `external_id` | If the role's trust policy requires one |
| `regions` | Only these regions. Default: `--region` if given, otherwise every region the account has enabled |
| `accept_file` | The findings [accepted](accepting.md) in this account. Relative to the accounts file |

Each entry needs a `role_arn` or a `profile`. There's nowhere to put an
access key, on purpose.

Reading is strict: a key Preflight doesn't know, two accounts with one name,
or the same role listed twice stops the scan with exit status 2 before AWS
is called.

## Getting the role into each account

Generate the template once and deploy it in every account, with the same
`TrustedPrincipalArn`: the user or role you'll run Preflight as.

```sh
preflight scan --modules all --save
```

In an AWS Organization, a CloudFormation StackSet does that in one go. The
role has the same name everywhere, so the ARNs differ only in the account
number. The identity you run as needs `sts:AssumeRole` on them.

## What happens

1. Preflight signs in to every account and lists them, with the ones it
   couldn't get into and why.
2. It shows the checks and permissions, and asks once.
3. It reads the accounts one after another. Each one's files are written as
   soon as it's done, so stopping with Ctrl-C keeps the accounts already
   read.
4. It prints the overview.

`--modules`, `--only`, `--days`, `--out`, `--redact`, `--no-json` and `--yes`
work as they do for one account, and apply to all of them. `--role-arn`,
`--profile`, `--current`, `--external-id` and `--accept-file` are about one
account, so they're refused: put them in the file.

| Flag | What you get besides the overview |
|---|---|
| none | A JSON export per account, and one of the overview |
| `--pdf` | The same, and a PDF per account |
| `--html` | The same, and a [web page](reopening.md#in-a-browser) of each account's report, with an overview page that links to them |
| `--markdown` | The same, and a Markdown copy of each account's report |
| `--terminal` | The same as none, with each account's whole report printed first |

## The overview

- **The total**, and a row per account. They're in the order to open their
  reports: most high-severity findings first, then the most money.
- **Not read.** Accounts missing from every figure on the page, and why.
- **Start here.** The first three things to fix anywhere, and which account
  each is in.
- **In more than one account.** Checks that found something in several. The
  same finding in four accounts often has one cause - a template, a module -
  and is one fix there instead of four. The terminal shows the first eight;
  the JSON has them all.

With `--html` the overview is a page too, `preflight-accounts-<timestamp>.html`.
It links to each account's page by file name, so keep them in one directory.

## When an account can't be read

The others still are. The overview names the one that wasn't and the command
exits 1, so a scheduled scan can tell a partial answer from a whole one. That
covers a role that can't be assumed, credentials that expire halfway, and two
entries that turn out to lead to the same account: the second is left out
rather than counted twice.

A check that was only *skipped*, for a missing permission, doesn't change the
exit status. It shows in the account's **Checks run** column and is explained
in its report.

## Accepted findings

A finding's ID says which region it's in but not which account. An entry for
production's lone admin would match staging's too, so `./preflight.toml`
isn't read in a scan of several accounts. Give each account its own file with
`accept_file`:

```sh
preflight accept AdministratorAccess --account production \
  --file production.toml --reason "One-person company until the seed round."
```

`--no-accept` counts everything, in every account.

## Comparing over time

Each account's export is an ordinary one, so [`preflight diff`](compare.md)
works on it. Say which account you mean, by name or ID:

```sh
preflight diff --account production
preflight history --account production
```

## Sharing it

With `--redact`, the accounts become `account-1`, `account-2` and so on, in
the overview, the reports and the file names. Why an account couldn't be
read is left out altogether. What's printed while the scan runs still uses
the real names.

To redact one account's scan afterwards, use
[`preflight report --redact`](reopening.md).

## The overview's JSON

Written as `preflight-accounts-<timestamp>.json`, next to the accounts' own
`preflight-report-<account>-<timestamp>.json`:

```jsonc
{
  "schema_version": 1,
  "summary": { "accounts_read": 2, "accounts_not_read": 1, "findings": 82,
               "estimated_monthly_savings_usd": 981.67, ... },
  "accounts":   [ { "name": "production", "id": "111111111111", "findings": 45,
                    "by_severity": {...}, "checks_not_run": 0, "files": [...] } ],
  "not_read":   [ { "name": "sandbox", "reason": "...", "hint": "..." } ],
  "start_here": [ { "account": "production", ...the finding... } ],
  "shared":     [ { "check": "unattached-ebs-volumes", "accounts": ["production", "staging"],
                    "findings": 5, "estimated_monthly_savings_usd": 149.0 } ]
}
```
