"""What to run about a scan's findings, written down and never run.

Preflight can't change an account, and this doesn't alter that: it turns
findings into AWS CLI commands in a document, for a person to read, fill in
and run with credentials of their own. Nothing in this package talks to AWS
or starts a process.

`commands` writes one command, `steps` says what running it means, and
`cost`, `access` and `services` know what to do about each check's findings.
"""
