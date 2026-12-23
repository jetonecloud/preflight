# The runbook

A report says what's wrong. `preflight runbook` writes down the AWS CLI
commands that would put it right, for you to read and run.

Preflight runs none of them. It reads the JSON export a scan wrote, makes no
AWS calls, and needs no credentials. The role it scans with only reads, so
it couldn't make these changes if it tried.

```sh
preflight runbook                             # everything the newest scan here left open
preflight runbook vol-0a1b2c3d4e5f60001       # one resource
preflight runbook idle-nat-gateways 'cost/*'  # a check, or a pattern over finding IDs
preflight runbook --severity high             # high severity only
preflight runbook --account production        # one of several accounts
preflight runbook --scan <export>.json        # a scan you name
```

It writes `preflight-runbook-<account>-<timestamp>.md`, into `--out` or here.
`--print` puts the Markdown on stdout instead, and `--json` the same as JSON.

## What's in it

First, a command that prints which account you're signed in to, and what it
should say. Then the findings, worst first, each with its steps:

| Marked | Means |
|---|---|
| **Look** | Reads, or waits. Changes nothing |
| **Change** | Changes something, and can be changed back |
| **Can't be undone** | Deletes something, or can't be counted on to reverse |

Anything deleted is looked at first, and copied first where a copy can be
made: a volume gets a snapshot, an instance an image, a database a final
snapshot. After the steps comes how to undo them, or what's lost.

Findings about the same resource point at each other. Read those together:
there's no use adding a standby to a database you're about to delete.

Some findings have no commands, and are listed at the end with their advice.
Turning on MFA takes the person whose phone it is, and encrypting a database
means moving to a copy of it.

## Before you run anything

- **One at a time.** It's a document, not a script, because each step needs
  you to read what the last one printed.
- **It's as old as the scan.** Scan again if that was a while ago.
- **Fill in the blanks.** `'<smaller-type>'` is something Preflight doesn't
  know. It's quoted, so a command you forgot to fill in is refused by AWS.
- **Use your own credentials**, for the account it names, in bash or zsh.
- **If Terraform or CloudFormation made it**, make the change there. A change
  made by hand is drift, and the next deploy may undo it.
- **It names your resources**, like the report. Keep it out of public places.

## What it won't do

- **Redacted scans** are refused. Their names are made up, so the commands
  would be too.
- **Accepted findings** are left out: you decided to keep those.
- **Unsafe names.** Resource names are quoted for the shell, and kept from
  being read by the AWS CLI as options or as files to open. A name that
  can't be written safely, such as one with a line break in it, gets no
  command.

## JSON

`--json` prints `schema_version` 1:

```json
{
  "schema_version": 1,
  "account": "123456789012",
  "scanned_at": "2026-10-22T14:15:00+00:00",
  "demo": false,
  "findings": [
    {
      "id": "cost/unassociated-public-ips/us-east-1/eipalloc-0123456789abcdef0",
      "title": "Elastic IP 203.0.113.17 isn't attached to anything",
      "severity": "low",
      "region": "us-east-1",
      "resource": "eipalloc-0123456789abcdef0",
      "recommendation": "Release it. ...",
      "steps": [
        {
          "effect": "permanent",
          "why": "Release it.",
          "command": "aws ec2 release-address --allocation-id ...",
          "fill_in": []
        }
      ],
      "undo": "None to count on. ...",
      "permanent": true
    }
  ],
  "by_hand": []
}
```

`effect` is `look`, `change` or `permanent`. A step with anything in
`fill_in` can't be run as it is. `by_hand` holds the findings with no
commands. Please don't pipe this into a shell.

## Adding commands for a check

A recipe is a function from a `Finding` to its steps, in `cost.py`,
`access.py` or `services.py` under
[`src/preflight/runbook/`](../src/preflight/runbook/), listed in `RECIPES` at
the bottom. Write each command as the API call it makes, never as text:
quoting happens in one place. Return `None` for a finding a command wouldn't
settle.

Then add one to `CASES` in
[`tests/test_runbook_recipes.py`](../tests/test_runbook_recipes.py). The
tests hold every command to AWS's own model of the call, and fail if a recipe
has no case. Try it with the real CLI as well: a few options are spelled
differently there, and go in `extra`.
