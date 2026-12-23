# The history of an account

[`preflight diff`](compare.md) says what happened between two scans.
`preflight history` reads every scan you've kept and says how it's going:
what each one found, what has been open longest, and what was fixed and came
back.

It makes no AWS calls and needs no credentials: it reads the JSON exports in
a directory.

```sh
preflight history                          # every scan in this directory
preflight history --in ./audits            # ... in another one
preflight history --account production     # one of several accounts
preflight history --last 4                 # show the last four scans
```

With several accounts' exports in the directory it follows the last one
scanned, unless `--account` names another by its ID or its name in the
[accounts file](accounts.md). Files that aren't exports and redacted exports
are passed over, and it needs at least two scans.

The history is only as long as the exports you keep, so keep them: a
directory, a private repository or a CI artifact will do. They name your
resources, so not a public one.

## What it shows

**A row for each scan**: what it left open, how much of that was high
severity, the monthly figure, and what had been fixed or was new by then.
`--last` limits the rows, 12 by default. Every scan is still counted.

| Column | Means |
|---|---|
| Fixed | Gone, and this scan looked where it was |
| New | Not there when an earlier scan looked, or fixed before and back again |
| Not looked for | Open before, and this scan skipped its check or left out its region, so the row's totals are short of it |
| First looked for | Found by a check, or in a region, no earlier scan covered. It may have been there all along |

The last two only appear when there's something in them. They're why a total
can fall with nothing fixed, or rise with nothing broken: a newer Preflight
has more checks.

**Came back**: open now, and fixed before. It usually means the fix was made
by hand and something, such as a template or a script, put the problem back.

**Open longest**: the ten findings in the latest scan with the earliest
start, the most serious first where they started together. The first scan can't know how old what it found is, so ages from
there say "at least".

**The figure at the top** is what was fixed and has stayed fixed, at the
price each finding last had.

## How age is counted

From the scan that first found it to the latest one, by the same rule as
`diff`: missing only means fixed if somebody looked.

- A scan that skipped the check, or left out the module or region, doesn't
  close a finding or restart its clock.
- A finding that was fixed and came back is counted from when it came back.
- [Accepting](accepting.md) a finding isn't fixing it. If it's counted again
  later, its age includes the time it was accepted.
- A finding the latest scan didn't look for is neither open nor fixed. The
  report says how many there are.

Dates are those of the scans, so with a scan a month, something fixed the
day after one is dated to the next.

## In a script

`--json` prints everything on stdout, with the readable copy still on stderr:

```jsonc
{
  "schema_version": 1,
  "account": { "id": "123456789012", "name": null },
  "summary": { "scans": 6, "open": 24, "accepted": 1, "fixed": 9, "unverified": 0,
               "came_back": 1, "fixed_monthly_usd": 410.0, "open_monthly_usd": 515.0 },
  "scans":    [ { "finished_at": "...", "findings": 31, "high": 6, "open_monthly_usd": 890.0,
                  "fixed": 0, "new": 0, "first_seen": 0, "unseen": 0, ... } ],
  "findings": [ { "id": "cost/oversized-instances/us-east-1/i-0abc", "status": "open",
                  "since": "...", "at_least": true, "days": 84, "fixed_at": [],
                  "came_back": false, "finding": {...} } ]
}
```

`status` is `open`, `accepted`, `fixed` or `unverified`, as of the latest
scan. For example, everything high severity that's been open over 30 days:

```sh
preflight history --json 2>/dev/null |
  jq -r '.findings[] | select(.status == "open" and .days > 30 and .finding.severity == "high") | .id'
```
