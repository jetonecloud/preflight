# Opening a scan again

A scan writes a JSON export next to its report, and the export has everything
the report was made from. `preflight report` makes the report again from it: on
screen, as a PDF, as a web page to search and filter, as Markdown for an issue
or a ticket, or as a redacted copy to share.

It makes no AWS calls and needs no credentials: it reads one file.

```sh
preflight report                                  # the newest scan in this directory
preflight report --pdf                            # ... as a PDF
preflight report --html                           # ... and as a web page, too
preflight report --markdown                       # ... and as Markdown, too
preflight report --in ./audits                    # the newest in another one
preflight report --account production             # the newest of one account
preflight report preflight-report-<acct>-<when>.json --pdf
```

With no file named, it says which one it picked. Redacted exports are passed
over when it looks, so name those. [Several accounts'](accounts.md) scans open
the same way, one account at a time; the overview file isn't a report and is
refused.

| Flag | What it does |
|---|---|
| `--pdf` | Write a PDF instead of printing the report |
| `--terminal` | Print it here. The default |
| `--html` | Write it as a web page as well, next to whatever else you asked for |
| `--markdown` | Write it as Markdown as well, next to whatever else you asked for |
| `--redact` | Take the account out of it |
| `--json` | With `--redact`, write a redacted copy of the export too |
| `--in ./audits` | Where to look when no export is named |
| `--account production` | Whose scan to look for, by ID or by its name in the accounts file |
| `--out ./board` | Where the files go. Default: here |

## It's the same report

What you get is the scan as it was: the account on the day it was read, at the
prices of the day, with whatever was [accepted](accepting.md) then set aside. The
PDF is the one the scan itself would have written. Accepting a finding since, or
fixing one, doesn't change it - scan again for that, and
[compare the two](compare.md).

## A copy to share

```sh
preflight report --redact --pdf --out ./share
```

Accounts, resources, addresses and emails are replaced with pseudonyms that hold
throughout the report: `vol-1` is the same volume everywhere. The figures and the
reasoning stay. The file name loses the account number, and the export you
started from isn't touched.

It hides the resources that have findings, and anything that looks like an AWS
ID, an IP address or an email. A name that only comes up in passing - a container
image's path, a task definition - isn't recognised as one, so read it through
before it leaves the building.

## In a browser

`--html` writes the report as one HTML file, named like the export with `.html`
on the end. Open it from disk: there's nothing to install or serve. It has the
same sections as the PDF, with each finding closed to one line until you open
it, and the same numbers on the findings.

- **Search** matches words anywhere in a finding: a name, an ID, an owner, a
  line of evidence. Several words all have to match.
- **Severity, module and region** narrow it further, and the line under them
  says how many are showing and what they come to a month.
- **Order** is as numbered, by saving, or by severity.
- **Printing** prints the findings that are showing, opened.

It's written alongside the report, not instead of it, and `scan` and `demo`
take `--html` too. [Several accounts](accounts.md) get a page each, and one in
front of them.

The page loads nothing: no fonts, no images, no scripts from anywhere else. Its
content security policy allows its own styles and its own script, by hash, and
refuses everything else, so a resource named like a script tag stays a name.
With JavaScript off, the search goes and the whole report is still there.

It holds what the JSON holds, account number included. Add `--redact` before
putting one anywhere other people can open it.

## In an issue or a ticket

`--markdown` writes the report as GitHub-flavoured Markdown, named like the
export with `.md` on the end. It has the same sections as the PDF, every finding
in full with its evidence and arithmetic, and reads as plain text where Markdown
isn't rendered. It's written alongside the report, not instead of it, and
`scan` and `demo` take `--markdown` too, so a scheduled scan can write it
without a second step.

```sh
preflight report --markdown --redact
gh issue create --title "Preflight: what's worth fixing" \
  --body-file preflight-report-<account>-<when>.md
```

Names, tags and messages in a report were written by somebody else, so all of
it is escaped: a resource called `[click here](...)` stays those words, a tag
can't break a table, and an `@name` or `#123` in a name goes into a code span,
so pasting a report never mentions anybody or links an issue. With `--redact`
the Markdown is redacted like the rest.

GitHub cuts an issue body off at 65,536 characters. A large account's report
can be longer than that; attach the file, or put it in a wiki page or a
repository, instead.

## What it refuses

- A file that isn't an export, or is missing part of one.
- An export from a newer Preflight than the one you're running.
- `--json` without `--redact`: the file you're opening is the JSON already.

Each exits with status 2 and says what to do instead. If a file can't be
written, it exits 1.
