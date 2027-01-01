# Changelog

All notable changes to this project are documented in this file. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- **Two more kinds of waste.** The Cost Check now looks for databases nobody uses and disks of the older, dearer kind. See [`docs/cost-check.md`](docs/cost-check.md#gp2-volumes).
  - `idle-databases`: running RDS instances without one connection in the whole window, priced with their storage and standby. Replicas, their sources, members of a cluster and new databases are left alone.
  - `gp2-volumes`: gp2 volumes in use that would cost less as gp3, one finding per region. The saving counts what gp3 charges to be as fast as the gp2 volume was, so it isn't always the 20% usually quoted, and a volume with nothing to gain isn't reported.
  - Neither counts money another check already does: a detached volume, or a stopped instance's disks, are only reported as things to delete.
  - No new permissions: a role already deployed runs both. Databases are priced by the pricing API, or a built-in table of common classes.
  - `preflight runbook` has commands for both, and `preflight demo` shows both: the copy of production a migration was rehearsed on, still running, and the API's disks.
- **The report as a web page.** `--html` on `preflight report`, `scan` and `demo` writes the report as one HTML file that opens from disk, for working through a long list of findings. See [`docs/reopening.md`](docs/reopening.md#in-a-browser).
  - Search by any words in a finding, narrow by severity, module and region, and order by saving or severity. It says how many are showing and what they come to a month.
  - The same sections as the PDF, and the same numbers on the findings. Each is one line until it's opened; printing opens what's showing.
  - It loads nothing from anywhere. Everything a report quotes is escaped, and a content security policy allows the page's own styles and script, by hash, and nothing else. Without JavaScript the whole report is still there.
  - With `--accounts`, each account gets a page, and an overview page links to them: what couldn't be read, the total, where to start, and what's wrong in more than one.
  - Written alongside the terminal report or the PDF, never instead of them, and never asked about. `--redact` covers it, file name included.
- **A runbook for what a scan found.** `preflight runbook` writes down the AWS CLI commands that would fix the open findings, for you to read and run yourself. Preflight still changes nothing: it makes no AWS calls to write one, and its role only reads. See [`docs/runbook.md`](docs/runbook.md).
  - Commands for 31 of the 39 checks: look first, take a copy where there's one to take, then the change. Each is marked as a look, a change, or something that can't be undone, and each finding says how to take it back. The rest are listed with their advice.
  - What Preflight can't know, such as which instance type to move to, is left as `'<smaller-type>'`, quoted so it can't run as it is.
  - Resource names are quoted for the shell and kept from being read as options or files by the AWS CLI. A name with no safe spelling gets no command.
  - Narrow it to a resource, a check or a pattern, or with `--severity`. `--print` and `--json` write to stdout instead of a file. Redacted scans are refused, and accepted findings are left out.
- **The history of an account.** `preflight history` reads every scan you've kept and says how it's going: what each one found, fixed and added, what has been open longest, and what was fixed and came back. No AWS calls, no credentials. See [`docs/history.md`](docs/history.md).
  - Keeps the rule `preflight diff` has: a finding is only fixed if a later scan looked for it. A skipped check or a region left out neither closes a finding nor restarts its clock, and the scan's row says how many it didn't look for.
  - A finding the first scan made is "at least" so many days old, since nothing looked before it.
  - `--account` follows one of several accounts, `--last` limits how many scans are shown, and `--json` prints every scan and finding on stdout (`schema_version: 1`).
- **The Upgrades Check.** A seventh module, run by default, about what's running on a version AWS has stopped supporting: some of it is charged extra for, some gets upgraded on a day AWS picks, and some can't be changed any more. Three checks. See [`docs/upgrades.md`](docs/upgrades.md).
  - `databases-past-support`: RDS and Aurora on a MySQL or PostgreSQL major version that's out of standard support, or has 120 days or less left. Extended Support is priced by the vCPU, Multi-AZ standby and third-year doubling included.
  - `kubernetes-past-support`: EKS clusters paying $0.60 an hour instead of $0.10, or about to.
  - `functions-on-retired-runtimes`: Lambda functions whose runtime is no longer patched, or whose code and settings can no longer be changed.
  - Only a surcharge being paid now counts as a saving. One that's coming is in the evidence, with its date and what it will cost. A database or cluster with extended support switched off is reported as the forced upgrade it's going to be.
  - Anything tagged as not production is left alone until it's costing extra.
  - The dates for databases and Kubernetes come from AWS during the scan. Lambda's are a table, since AWS only publishes a page; findings say when it was reviewed.
  - The role gains `rds:DescribeDBMajorEngineVersions`, `eks:ListClusters`, `eks:DescribeCluster`, `eks:DescribeClusterVersions` and `lambda:ListFunctions`. A role deployed earlier needs updating; until then these checks are reported as skipped. `lambda:ListFunctions` returns environment variables too, which Preflight drops unread.
  - `preflight demo` shows all three: a Kubernetes cluster and a MySQL database paying for extended support, a production PostgreSQL with two months left, and a thumbnailer on Node.js 12 that nobody can deploy to.
- **Data stored unencrypted.** A tenth security check, `unencrypted-storage`, since AWS can't encrypt a database or a disk in place and an unencrypted snapshot is the only kind that can be made public. See [`docs/security.md`](docs/security.md#data-stored-unencrypted).
  - RDS databases with storage encryption off. An Aurora cluster is one finding, however many instances; a read replica is fixed with its source and not reported apart.
  - Unencrypted EBS volumes, one finding per region with the biggest named. Medium severity where encryption by default is off, low where it's on and they predate it.
  - A region with encryption by default off is reported even when every volume in it is encrypted, at low severity. A region with no volumes isn't.
  - Non-production and ignored resources are left alone. Nothing is priced.
  - The role gains `ec2:GetEbsEncryptionByDefault`. A role deployed earlier needs updating; until then the check is reported as skipped.
  - `preflight demo` shows it: the Irish reporting database, the analytics disk in a region that doesn't encrypt new volumes, and two staging API disks from before us-east-1 started to.
- **The report as Markdown.** `--markdown` on `preflight report`, `scan` and `demo` writes the report as GitHub-flavoured Markdown next to the JSON, for an issue, a pull request, a wiki page or a ticket. See [`docs/reopening.md`](docs/reopening.md#in-an-issue-or-a-ticket).
  - The same sections as the PDF: the number, the three to do first, an index, every finding with its evidence and arithmetic, what was accepted, what was checked, what the scan couldn't see, and the method.
  - Written alongside the terminal report or the PDF, never instead of them, and never asked about. `--accounts` writes one per account.
  - Everything a report quotes is escaped: a resource name can't become a link, an image, HTML or a broken table, and `@name` or `#123` goes into a code span, so pasting a report mentions nobody.
  - `--redact` covers it, file name included.
- **Data anyone can take.** Three security checks for what a public bucket check misses. See [`docs/security.md`](docs/security.md#public-snapshots-and-images).
  - `public-snapshots`: EBS snapshots and AMIs shared with every AWS account.
  - `public-database-snapshots`: RDS and Aurora snapshots every AWS account can restore. Sharing with named accounts isn't reported.
  - `public-databases`: databases with public access on. High severity when a security group lets the internet reach the database's port, low when none does.
  - The role gains `rds:DescribeDBSnapshotAttributes`, `rds:DescribeDBClusterSnapshots` and `rds:DescribeDBClusterSnapshotAttributes`. A role deployed earlier needs updating for `public-database-snapshots`, which is reported as skipped until then. The other two work with the role as it was.
  - `preflight demo` shows each of them.
- **Certificates about to expire.** A sixth reliability check, `expiring-certificates`, about ACM certificates in use: ones that have expired or soon will with nothing to renew them, and ones ACM is failing to renew. See [`docs/reliability.md`](docs/reliability.md#certificates-about-to-expire).
  - Imported certificates are reported with 30 days left, or a quarter of their lifetime if that's sooner, so 90-day certificates a tool replaces aren't reported every time.
  - A renewal that failed, or has waited days for a DNS record or an email, is reported with what to put right. One ACM has in hand isn't.
  - Unused certificates and ones tagged as not production are left alone. Hostnames only appear as the finding's name, so `--redact` hides them.
  - The role gains `acm:ListCertificates` and `acm:DescribeCertificate`. A role deployed earlier needs updating; until then the check is reported as skipped.
  - `preflight demo` shows both: the shop's imported certificate with 11 days left, and the API's, whose validation record someone deleted.
- **Opening a scan again.** `preflight report` makes the report from a scan's JSON export, so a PDF, or a copy to share, no longer has to be decided on before the scan. No AWS calls, no credentials. See [`docs/reopening.md`](docs/reopening.md).
  - Opens the newest export in the directory, or in `--in`, or of `--account`, or the one you name. `--pdf` writes the PDF the scan itself would have written.
  - `--redact` takes the account out of a scan already made, on screen or in the PDF; `--json` writes a redacted copy of the export too. The original isn't touched.
  - Exports from earlier versions open. A scan's terminal report now ends with the command for its PDF.
- **Scanning several accounts.** `preflight scan --accounts accounts.toml` reads every account listed in a file, writes a report for each, and prints one overview: the total, the accounts in the order to open them, the first three things to fix anywhere, and the checks that found something in more than one account. See [`docs/accounts.md`](docs/accounts.md).
  - Each entry names a role to assume or a profile, and optionally its regions, external ID and accept file. Reading is strict, and there's nowhere to put an access key.
  - It signs in to every account before reading any. One that can't be read doesn't stop the others: the overview names it and why, and the command exits 1.
  - Two entries that lead to the same account are counted once. Each account's files are written as it finishes, so stopping halfway keeps what was read.
  - `./preflight.toml` isn't applied to several accounts, since a finding's ID doesn't say which account it's in. Each account can have its own `accept_file`.
  - The overview is exported too, as `preflight-accounts-<timestamp>.json` (`schema_version: 1`). With `--redact`, accounts become `account-1`, `account-2`.
  - `preflight diff` and `preflight accept` take `--account`, a name or an ID, for a directory with several accounts' exports in it. An account's export gains `account.name`, an added field.
- **Accepting a finding.** For the findings you've decided to live with, when tagging the resource `preflight:ignore` isn't possible - a finding about the whole account, or an account you can only read - or when the decision should carry a reason and a date. `preflight accept <finding> --reason "..."` writes an entry to `./preflight.toml`, and a scan run from that directory lists what it accepts under **Accepted**, with the reason, and leaves it out of the monthly figure, the severity counts and the three things to do first. See [`docs/accepting.md`](docs/accepting.md).
  - Name a finding by anything that picks it out of the latest scan - part of its ID, the resource's ID, its name - or accept several with a pattern (`cost/unattached-ebs-volumes/*`). What matches several findings is refused with the list.
  - `--until 2027-03-01` or `--days 90` puts a date on it. When the date passes, the finding counts again, with a line of evidence saying it was accepted and until when. `--by` records who decided.
  - `preflight accept` on its own lists what's accepted, flags entries whose date has passed, and prints the IDs the latest scan left open. `--remove` takes an entry out. Entries are added and removed as text, so comments in the file survive.
  - Nothing is hidden: wherever a total is printed the report says how many accepted findings, worth how much, it leaves out; a check whose only finding was accepted reads `1 accepted` rather than `clear`; and an entry that matched nothing the scan looked for is pointed out as fixed or mistyped.
  - `preflight scan` reads the file before the account, so a missing reason or a misspelt key stops it while it's still free. `--accept-file` names another file; `--no-accept` counts everything.
  - The JSON export gains `accepted` (each finding, and the entry that accepted it), `acceptances` (the file, the entries that ran out, the ones that matched nothing) and `summary.accepted`. Added fields: `schema_version` stays 1. `--redact` covers them.
  - `preflight diff` puts a finding accepted since the earlier scan under **Accepted** rather than *Fixed*, and doesn't price it as a saving. One accepted before and counted again is *still open*, not *new*.
- `preflight demo` shows it: the manual snapshot from before the v2 cutover is over a year old, and Maya has accepted it for another two months as the rollback point.
- **The Bus Factor Check.** A sixth module, run by default, about how much of the account depends on one or two people - and the last of the modules Preflight declared, so every module now runs. Three checks: one or two people behind 90% of the last month's changes made by hand (read from CloudTrail's event history), a single IAM user holding `AdministratorAccess` with no role to fall back on or more than five holding it, and tagged resources with no `Owner`, `Team` or `Contact` tag when the rest have one (or nothing in the account naming an owner). See [`docs/bus-factor.md`](docs/bus-factor.md).
  - Tells people from pipelines by the session: root, Identity Center, console sessions and IAM users with a console password are people; other roles and key-only users are automation, mentioned but never counted against anyone. Sign-ins, failed calls and anything AWS did on someone's behalf aren't changes.
  - Reads the most recent 1,000 changes per region over 30 days (or `--days`, up to 90), and says so when a busy region was sampled.
  - Guards throughout: fewer than 20 changes by hand, any role holding `AdministratorAccess` (people may come in through Identity Center or a break-glass role), nobody holding it (admin then comes from a policy of the account's own), resources a CloudFormation stack manages, non-production and ignored resources, and accounts with fewer than ten tagged resources.
  - The role gains `iam:ListEntitiesForPolicy` and `iam:GetGroup`, and loses `iam:ListRoles`, `iam:ListPolicies` and `s3:GetBucketTagging`, which nothing called.
- `preflight demo` runs it too: Maya makes 58 of the 62 changes people made last month and is the only admin, directly and through a group nobody else joined, while three resources - the production thumbnailer among them - never got the Owner tag the rest use. The contractor's failed attempts, sign-ins, auto scaling, a staging balancer, a sandbox function and the network stack's VPC are the near-misses the guards leave alone.
- **The Delivery Check.** A fifth module, run by default, about whether what's running is what was deployed and could be deployed again. Three checks: CloudFormation stacks stuck after a failed deploy (`UPDATE_ROLLBACK_FAILED` is high severity) or whose last drift detection found hand edits, ECS services whose task definition runs `:latest` or an untagged image, and running instances launched from an AMI that's been deregistered or is more than a year old. See [`docs/delivery.md`](docs/delivery.md).
  - Never starts drift detection, which is a write: it reports what the last detection found, names the drifted resources, and hedges when that was over a month ago.
  - Guards throughout: failures from the last day, nested stacks (reported through their parent), images pinned by digest, `:latest` in one of the account's own ECR repositories with immutable tags, non-production services, stopped instances, and anything launched this week.
  - One finding per AMI, naming the instances launched from it, since the fix is one new image.
  - The role gains `ecs:DescribeTaskDefinition`, and loses `cloudformation:ListStacks`, `cloudformation:DescribeStackDriftDetectionStatus`, `ecr:DescribeImages`, `ec2:DescribeLaunchTemplates`, `codedeploy:ListApplications` and `codedeploy:GetDeploymentConfig`, which nothing called.
- `preflight demo` runs it too: a data pipeline stuck since its update and rollback both failed, a security group opened by hand under the network stack, a checkout worker on a `:latest` that moves, notifications on an untagged image, a reporting worker whose image was deleted, and an API box on last spring's base image — each next to a near-miss the guards leave alone.
- **The Reliability Check.** A fourth module, run by default, about what one failure would take down. Five checks: databases with backups off and no recent snapshot, databases with no standby (Multi-AZ off, or an Aurora cluster of one), load-balanced services with every target unhealthy, a lone target or every target in one zone, ECS services with no tasks running, one task or one subnet, and Auto Scaling groups with healing suspended, EC2-only health checks behind a load balancer, or one zone. See [`docs/reliability.md`](docs/reliability.md).
  - Believes an environment tag: anything tagged dev, test, staging, preview and the like is left alone, and anything tagged production is reported with high confidence. Untagged, a finding is medium confidence and says how to tag it.
  - Guards throughout: a snapshot from the last two days (AWS Backup's included) counts as a backup, read replicas and Aurora instances aren't judged on their own, target groups an Auto Scaling group manages can have one target, targets still starting up aren't an outage, services mid-deploy and daemon services aren't judged on their counts, groups parked at zero have nothing to heal, and anything created this week is left alone.
  - When every target is failing, the finding quotes AWS's reason ("Health checks failed with these codes: [404]").
  - A resource with several problems gets one finding, titled by the worst.
  - The role loses `ecs:DescribeClusters`, which nothing calls. Everything else it reads was already there.
- `preflight demo` runs it too: a reporting database with backups switched off for an import, an `/admin` route whose health check asks for a page that's gone, a crash-looping notifications service, a checkout worker of one, an API tier deaf to its load balancer and batch workers with healing suspended — each next to a near-miss the guards leave alone.
- **`preflight diff`: did it work?** Compares two scans of one account from their JSON exports — no AWS calls — and says what was fixed, what's new, what's still open, and what moved (a severity or a monthly figure that changed), leading with the monthly figure fixed when anything is priced. See [`docs/compare.md`](docs/compare.md).
  - A finding is only called fixed if the later scan looked for it. A check that was skipped, failed or left out with `--only`, a module not selected, or a region narrowed away puts it under *can't tell*, with the reason. The same goes the other way: a region scanned for the first time doesn't make everything in it new.
  - Name both exports, name only the earlier one and it finds the newest scan of that account since, or name neither and it compares the last two scans in the directory (`--in` for another one).
  - Refuses two different accounts, redacted exports (pseudonyms are numbered per report, so they can't be matched), the same file twice, and exports from a newer Preflight — each with what to do instead.
  - `--json` prints the comparison on stdout, versioned (`schema_version: 1`); `--fail-on-new` exits 1 when anything new turned up, for a scheduled scan in CI.
- **The Security Check.** A third module, run by default, about who can get into the account and what's been left open. Six checks: a root user with no MFA or with access keys, buckets S3 reports as public (and buckets with no Block Public Access at all), security groups open to the internet on database and admin ports, console users without MFA, access keys nobody has used in months, and regions no logging CloudTrail trail covers. See [`docs/security.md`](docs/security.md).
  - Guards throughout: web ports open to the world, groups no network interface uses, users less than a week old, keys created this month or already inactive, buckets outside the scanned regions, and any one logging trail — organisation trails included — covering a region.
  - The role gains `iam:GetLoginProfile`, `iam:ListUserTags` and `ec2:DescribeNetworkInterfaces`, and loses `iam:GetAccountPasswordPolicy` and `s3:GetEncryptionConfiguration`, which nothing called.
- `preflight demo` runs it too: root's leftover access key, a contractor's unused password, CI's abandoned key, Postgres open to debug a migration, an exports bucket made public for a demo, and a trail in one region of two — each next to a near-miss the guards leave alone.
- A test asks boto3 whether every action a check declares is a real client method, since the test stubs answer anything.
- **The Observability Check.** A second module, run by default alongside the Cost Check, about whether anyone would find out when something breaks. Three checks: alarms that notify nobody (actions switched off, no actions at all, or every SNS topic gone or without a confirmed subscriber — reported once per topic, since one subscription fixes every alarm behind it), databases and load balancers that no CloudWatch alarm mentions, and log groups with no retention period. See [`docs/observability.md`](docs/observability.md).
  - Guards throughout: alarms that scale or recover something, the children of a composite alarm, topics in another region, Aurora instances covered by a cluster alarm, alarms built from metric math, stopped or brand-new resources, and log groups under a gigabyte or less than a week old.
  - Medium confidence where it can't see everything — monitoring outside CloudWatch is invisible to it, and the finding says so.
  - No new permissions: every action it reads was already in `iam/policy.json`. A role generated for `--modules observability` alone is nine read-only actions.
- `preflight demo` runs it too, against a sample account with a muted staging alarm, database alarms sent to a topic whose email nobody confirmed, an unwatched database in Ireland, and Lambda logs kept since launch — each next to a near-miss the guards correctly leave alone.

### Fixed
- `--redact` only knew the names it had come across so far, so a finding could mention a database or a bucket by name when that resource's own finding came later. Every name is now learnt first, and pseudonyms are numbered in the order the report lists them.
- `--redact` left the name of the accept file in a report of one account. Unless it's `preflight.toml`, it's usually named after the account.
- `--redact` replaced names inside other words, so a user called `sam` turned "same" into "iam-user-1e", and treated words AWS chose as names: "One user can administer the account-changes-1". The account, the root user, regions and `AdministratorAccess` are now left as they are.
- `--redact` left the profile's name in the command a report was made with. Profiles tend to be named after the account.
- `--redact` left email addresses in place - Identity Center usernames, and the value of many Owner tags - so a report shared to be anonymous could still say who held the keys. They now get a stable pseudonym (`person-1`) like any other identifier.
- `s3:ListAllMyBuckets` and `s3:GetBucketPublicAccessBlock` are called by their S3 operation names (`ListBuckets`, `GetPublicAccessBlock`), which the IAM names don't match.
- Findings without a dollar figure no longer get one. The report printed `-/month` after them, `$0.00/month` above a check that prices nothing, and an "Estimated saving" of zero for a scan that found plenty. Now the figure is left out, and a report with nothing priced leads with how many findings it has — in the terminal and in the PDF.
- `preflight demo` recursed until the stack ran out if a check asked the sample account for an operation it had no answer for. It now answers with nothing.

## [0.2.0] - 2026-11-03

The release where `scan` actually scans. 0.1.0 could generate the role; this one reads the account with it, reports what it found, and writes that report where you want it.

### Added
- **The Cost Check runs.** `preflight scan --role-arn <arn>` (or `--profile`, or `--current` for CloudShell and ambient credentials) reads the account and reports on it. Nine checks: unattached EBS volumes, Elastic IPs attached to nothing, idle NAT gateways, load balancers with nothing behind them, instances stopped for a month or more, stopped RDS instances, snapshots nothing is using, old manual database snapshots, and instances bigger than their workload. See [`docs/cost-check.md`](docs/cost-check.md).
  - Scans every region the account has enabled by default; `--region us-east-1,eu-west-1` narrows it.
  - Before reading anything, prints every call it's about to make — including the region, pricing and tag reads no single check owns — and asks. `--yes` skips the question; without a terminal it says it's going ahead rather than hanging.
  - Each finding carries its own arithmetic. Estimates use us-east-1 list prices (the lowest AWS charges), discount snapshots for being incremental, and model no Savings Plans or Reserved Instances. A figure that can't be known is omitted rather than guessed.
  - Guards against false positives throughout: volumes detached this week, snapshots an AMI depends on, instances with one busy hour a day, network-heavy boxes with quiet CPUs, spot and dedicated capacity, automated RDS snapshots, and anything younger than the metric window. An empty CloudWatch series is treated as "we don't know", never as zero.
  - `preflight:ignore` on a resource silences it everywhere. Set the value to `false` to switch the tag off without removing it.
  - `--only <check>`, `--days N`, `--out <dir>`, `--no-json`, and `--list-checks`.
- **The report is the terminal.** It opens with three lines — what was found, where the JSON went, how to move — and then shows itself a section at a time: the estimated monthly saving, the three things worth doing first, an index of every finding, each check's findings with their evidence and derivation, what was checked, what the scan couldn't read and why, and how the numbers were worked out. Plain ASCII tables throughout. Nothing to open, nothing to fetch.
  - Arrow keys move between sections, Enter goes forward, `a` prints the whole report at once, `q` leaves. A section taller than the window is measured and split rather than scrolled off the top.
  - Without a terminal to read keypresses from — a pipe, CI, a log — every section is printed in order instead, so nothing is hidden from a script.
- **The report as a PDF**, for when the person who needs to read it isn't the person who ran the scan. The same sections off the same `ScanResult`, paginated, with a contents page, a footer naming the account on every page, and every finding printed in full with its evidence and derivation — nothing behind a keypress, because paper hasn't got any. Set in Helvetica, with ruled tables, one teal accent for headings, three colours for severity, and nothing set in capitals: a document to be read and printed, not a dashboard. Colour is always the second signal — every coloured word is written out — so the report means the same thing in greyscale.
  - Preflight writes the PDF itself: no rendering engine, no browser, no system libraries, and no new dependency. It asks for the base fonts every reader already has, so there are no scripts, no links out, and nothing fetched when the file is opened. Content streams are left uncompressed so the file can be read with `strings`.
  - The Jet1 mark on the cover and in the colophon is the one image, and it ships inside Preflight. A plain PNG's pixel data is already in the one compressed form a PDF understands — PNG's scanline filtering is PDF's predictor 15 — so it's copied in rather than decoded, which is what keeps the writer dependency-free.
  - The report says who made it: what Preflight is, who Jet1 are, and where to find both, for a reader who never ran the tool.
  - The same scan always produces the same bytes — the creation date comes from the scan, not the clock.
- **A choice of where the report goes.** An interactive scan asks two questions before it reads anything: the terminal or a PDF, and then whether to keep the JSON export. The first is an arrow-key choice — Up/Down to move, Enter to choose — redrawn in place so the scan plan above it stays on screen. `--pdf`, `--terminal` and `--no-json` each answer one of them and skip it. Both questions are settled before the account is read, so a scan nobody is watching still finishes by writing its files. Where there's nobody to ask — a pipe, CI, `--yes` — the defaults are unchanged: the terminal report and the JSON.
- **A versioned JSON export** (`schema_version: 1`) written alongside the printed report, with stable finding IDs so two scans can be diffed to see what actually got fixed. `--no-json` leaves the terminal copy as the only output.
- **`--redact`** replaces account and resource identifiers with stable pseudonyms — the same volume is `vol-1` throughout — leaving the findings, numbers and reasoning intact.
- **`preflight demo`** renders a sample report by running the real checks against a made-up account, so what it shows is what the tool does, including the cases the guards correctly decline. No AWS calls, no credentials.
- **Last month's bill as context**, via `ce:GetCostAndUsage`, so the report can say "about 11% of your bill" instead of leaving you to work out whether $530 matters. Optional: denied means the comparison is left out.
- **Checks can only make the calls they declare.** `ScanContext` refuses any action outside the running check's declaration, and a test asserts a module's `iam_actions` is exactly the union of its checks' actions and its support actions. The role you read before deploying is now provably the complete set of calls Preflight can make.
- **Gaps are reported, never papered over.** A check denied a permission is marked skipped with the action named, in the terminal and in the report, alongside the command to regenerate a complete role. A region that won't answer is noted and the scan carries on.
- **Homebrew and Docker, which the docs already promised.** `brew install jetonecloud/tap/preflight` installs the same prebuilt binary the installer downloads, checksum and all — the formula is rendered from a template in this repo and committed to the tap by the release, so the version, the four asset URLs and their checksums can't drift from what actually shipped. `docker run ghcr.io/jetonecloud/preflight` runs the wheel in a slim Python image, as uid 1000 rather than root, with `preflight` as the entrypoint and `/out` as the working directory, so `-v "$PWD:/out"` leaves the report in the directory you ran it from. Built for amd64 and arm64, tagged with the version, the minor series and `latest`, and attested like the binaries. See [`docs/installation.md`](docs/installation.md), and [`docs/release.md`](docs/release.md) for the one-time tap and registry setup.
- Docs: [`docs/cost-check.md`](docs/cost-check.md), [`docs/installation.md`](docs/installation.md) and [`docs/cloudshell.md`](docs/cloudshell.md) — the last two were linked from the README but didn't exist.

### Changed
- `preflight scan --list-checks` is the finer-grained companion to `--list-modules`: it prints each check and the exact permissions it needs.
- The `cost` module is now a package (`modules/cost/`) grouped by what each check reads. `from preflight.modules.cost import COST` is unchanged.
- The finding schema in `CONTRIBUTING.md` now matches the code: dollar fields carry their currency (`estimated_monthly_savings_usd`), and the derivation is a first-class field rather than a line of evidence.
- Tested on Python 3.11 through 3.14, and the classifiers say so.

### Fixed
- `SECURITY.md` claimed Preflight checks the permissions of the identity it runs as. It can't — that needs `iam:SimulatePrincipalPolicy`, which it deliberately doesn't ask for. It now describes what the identity's ARN alone can tell you, which is what the code does.
- `README.md` and `SECURITY.md` described opt-in email delivery and `preflight preview` as though they worked. Both are marked as planned; `preflight preview` is still a stub.
- Old manual RDS snapshots: the check now re-checks `SnapshotType` on each snapshot rather than trusting the request filter, so automated backups can't be reported as waste if the filter ever fails to apply.

### Notes
- Dollar figures come from a hard-coded table of us-east-1 list prices in `core/pricing.py`, carrying the date it was last reviewed, plus `pricing:GetProducts` for instance rates. **Re-check the table against AWS's pricing pages before cutting a release.**
- The Homebrew tap isn't published yet: the formula and its renderer ship in this repo, but the release skips the tap until it's configured. `brew install jetonecloud/tap/preflight` doesn't work for this version — use the installer, `pipx`, `uv` or Docker.

## [0.1.0] - 2026-10-04

The permissions, first. Everything needed to generate and read the read-only role, with no check wired up to use it yet.

### Added
- `preflight scan` first slice: pick modules, then generate the read-only CloudFormation role those modules need. Runs entirely offline — no AWS calls, no credentials.
  - Interactive picker listing every module, with Cost Check selectable and the rest marked as coming soon.
  - A second picker for the permissions themselves: every AWS service the selected modules need starts checked, and you can switch off the ones you'd rather not grant. Up/Down to move, Enter to check or uncheck, `a` for all and `n` for none, then Enter on the Continue row. Where keypresses can't be read one at a time — a pipe, CI — the same picker takes typed answers instead. `sts:GetCallerIdentity` is always included. Non-interactively that's `--services ec2,rds`.
  - One step to a screen: each step clears the last and keeps the wordmark, and step 3 just asks where to save — press Enter for the directory you ran the command from.
  - `--modules cost --save` for non-interactive use, plus `--services`, `--print`, `--out`, `--force` and `--list-modules`.
  - Generated templates are deterministic, carry the command that reproduces them (including any service narrowing), and name only the actions the selected modules declare.
- Module registry (`preflight.modules`) where each module declares the IAM actions its checks call. The union of all modules matches `iam/policy.json`, which a test enforces.
- Generation-time read-only guard (`preflight.core.iam`): a module that declares a write or wildcard action fails the build rather than ending up in a deployed role.
- `preflight --version`, on stdout, so scripts (including the installer) can read it.
- Release pipeline: tagging `v*` reruns CI, checks the tag against `preflight.__version__`, builds a single-file binary per platform with PyInstaller, smoke-tests each one by generating a role template with it, then publishes the binaries, `checksums.txt`, a signed build provenance attestation, and `install.sh` to GitHub Releases — plus the sdist and wheel to PyPI via trusted publishing. See [`docs/release.md`](docs/release.md).
- `install.sh`: detects platform, downloads from the latest release, verifies the SHA-256 against `checksums.txt` and refuses to install on a mismatch. Honours `PREFLIGHT_VERSION` and `PREFLIGHT_BIN`. This is what `curl -fsSL https://jetonecloud.com/preflight | sh` serves.
- Project scaffolding: license, contribution guidelines, security policy, issue/PR templates, CI workflow.

### Fixed
- Repository links pointed at a `jet1-cloud/preflight` that doesn't exist; they're `jetonecloud/preflight` now.
- `SECURITY.md` described a `.sig`/`.sha256` verification flow and a `docs/verifying-releases.md` that didn't exist. It now documents the checksum and `gh attestation verify` steps the release pipeline actually produces.

### Notes
- The checks themselves aren't wired up yet, so `--profile`, `--region` and `--role-arn` are accepted but inert. This release gets the permissions in place first.
