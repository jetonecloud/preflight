# Accepting a finding

Some findings are right and you're keeping the thing anyway: the snapshot
that's a year old because it's the rollback point, the account with one
admin because the company is one person. A report that keeps leading with
those stops being read.

There are two ways to say "we know":

| | Tag the resource `preflight:ignore` | Accept the finding |
|---|---|---|
| Where it lives | In the AWS account, on the resource | In `preflight.toml`, next to your reports |
| Needs | Write access to the account | Nothing: it's a file |
| Works for account-wide findings | No - there's nothing to tag | Yes |
| Says why | Only if you put it in the tag's value | Always: a reason is required |
| Runs out | No | On the date you give it, if you give one |
| In the report | Gone | Listed under **Accepted**, with the reason |

Tagging is still the right answer for a resource that should simply never
be looked at. Accepting is for a decision: it keeps the finding in view,
puts a reason next to it, and can bring it back on a date.

It makes no AWS calls and needs no credentials.

## Accepting one

Run a scan, then name the finding. Anything that picks one finding out of
the latest scan in the directory will do - part of its ID, the resource's
ID, the resource's name:

```sh
preflight accept app-prod-before-v2-cutover \
  --reason "The rollback point for the v2 cutover." --until 2027-03-01
```

That writes the finding's whole ID to `./preflight.toml`:

```toml
[[accept]]
finding = "cost/old-database-snapshots/us-east-1/app-prod-before-v2-cutover"
reason = "The rollback point for the v2 cutover."
until = 2027-03-01
```

The next scan run from that directory reads it. Commit the file next to
wherever you keep your scans; it's meant to be read by the next person.

| Flag | What it does |
|---|---|
| `--reason`, `-r` | Why. Required - asked for at a terminal, an error in a script |
| `--until 2027-03-01` | The last day it's accepted. After that it counts again |
| `--days 90` | The same, counted from today |
| `--by maya` | Who decided. Printed next to the reason |
| `--file decisions.toml` | Another accept file. Default: `./preflight.toml` |
| `--in ./audits` | Where the latest scan's JSON export is. Default: here |
| `--account production` | Which account's latest scan, where the directory has [several](accounts.md) |
| `--remove` | Take the finding's entry out instead |

If what you typed matches several findings, nothing is written and the
matches are listed. If it matches none, it's refused - unless it's a whole
ID (`module/check/region/resource`), which is taken as written, so an entry
can be made before the first scan or for an account scanned elsewhere.

## What's accepted, and what could be

```sh
preflight accept
```

With no finding named, it lists every entry in the file - flagging any
whose date has passed - and then the IDs of the findings the latest scan
left open, one to a line, to copy from.

## Several at once

`*` stands for anything and `?` for one character, so one entry can cover a
check, a region or a module:

```sh
preflight accept 'cost/unattached-ebs-volumes/eu-west-1/*' \
  --reason "The Dublin migration; cleaned up in January." --until 2027-01-31
```

It says how many findings in the latest scan the pattern covers. A pattern
also covers findings that don't exist yet, which is the reason to give it a
date. Nothing else is special in a pattern: brackets in a resource name are
just brackets.

## What a scan does with it

```sh
preflight scan --role-arn <arn>                              # reads ./preflight.toml if it's there
preflight scan --role-arn <arn> --accept-file decisions.toml # another file
preflight scan --role-arn <arn> --no-accept                  # count everything
```

The file is read before the account is, so a mistake in it stops the scan
while it's still free. The plan printed before the scan says the file is in
play and how many entries it has.

An accepted finding is still looked for and still reported. It:

- is listed under **Accepted**, with its reason, the date and who decided;
- is left out of the monthly figure, the severity counts and the three
  things to do first - and wherever a total is printed, the report says how
  many findings, worth how much, it leaves out;
- makes its check read `1 accepted` rather than `clear`, when it was the
  only thing the check found;
- is in the JSON export under `accepted`, exactly as it would have been
  under `findings`, with the entry that accepted it.

The same section reports the rest of the file:

- **Ran out.** An entry whose `until` has passed no longer accepts
  anything. The finding counts again, with a line of evidence saying it was
  accepted until that date and why. The date is judged on the day of the
  scan, so an old report doesn't change when it's reread.
- **Matched nothing.** An entry for a finding this scan looked for and
  didn't find: it was fixed, or the ID is mistyped. Only said when the scan
  ran that check and covered that region - a cost-only scan says nothing
  about an accepted security finding.

With `--redact`, accepted findings get the same pseudonyms as the rest of
the report, the reason is scrubbed like any other sentence, and who decided
is dropped.

## The file

```toml
# Comments are yours to keep: preflight accept appends and removes entries
# as text, and leaves everything else as you wrote it.

[[accept]]
finding = "bus-factor/admins-one-or-many/global/AdministratorAccess"
reason = "One-person company until the seed round closes."
until = 2027-03-01
by = "maya"
```

| Key | |
|---|---|
| `finding` | Required. A finding's ID, or a pattern |
| `reason` | Required. Printed in the report in place of the finding |
| `until` | Optional. A date, `2027-03-01`; the last day the entry holds |
| `by` | Optional. Who decided |

Reading is strict. A missing reason, an `until` that isn't a date, or a key
Preflight doesn't know (`untill`) stops the scan with exit status 2 and the
entry's number, rather than quietly accepting nothing - or accepting
something forever.

When several entries match a finding, the first one still in date wins.

## In a comparison

[`preflight diff`](compare.md) doesn't count an accepted finding as fixed.
A finding open in the earlier scan and accepted in the later one goes under
**Accepted**, with the reason, and its monthly figure isn't added to the
money saved. One that was accepted before and counts again now is *still
open* rather than *new*, so a lapsed entry doesn't fail a build under
`--fail-on-new`.

## In the JSON export

```jsonc
{
  "summary": { "findings": 43, "accepted": 1, ... },
  "findings": [ ... ],
  "accepted": [
    {
      "id": "cost/old-database-snapshots/us-east-1/app-prod-before-v2-cutover",
      ...the finding, as under "findings"...
      "accepted": { "finding": "cost/old-database-snapshots/...", "reason": "...",
                    "until": "2027-03-01", "by": "maya" }
    }
  ],
  "acceptances": {
    "file": "./preflight.toml",
    "lapsed": [ { "id": "...", "finding": "...", "reason": "...", "until": "2026-11-01", "by": null } ],
    "unused": [ { "finding": "...", "reason": "...", "until": null, "by": null } ]
  }
}
```

`accepted` and `acceptances` are always present, and empty when there's no
accept file. Each check in `checks` carries how many of its findings were
accepted. These are added fields, so `schema_version` is still 1.
