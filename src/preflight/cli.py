from __future__ import annotations

import re
import shlex
import sys
from collections.abc import Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any, NoReturn

import click
import typer

from preflight import __version__, keys, ui
from preflight.core.cfn import DEFAULT_FILENAME, render_role_template
from preflight.core.iam import collect_actions, selectable_services
from preflight.modules import (
    BASE_ACTIONS,
    REGISTRY,
    Module,
    ModuleError,
    ModuleNotAvailableError,
    UnknownModuleError,
    available_modules,
    resolve,
)

app = typer.Typer(
    name="preflight",
    no_args_is_help=True,
    add_completion=False,
    help="Free, read-only AWS audit CLI. Finds the first three things to fix "
    "in deploys, cost, and bus factor.",
)

TOTAL_STEPS = 3


def _show_version(value: bool) -> None:
    """`--version` on stdout, so a script can read it."""
    if value:
        typer.echo(f"preflight {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            "-V",
            callback=_show_version,
            is_eager=True,
            help="Show the version and exit.",
        ),
    ] = False,
) -> None:
    pass


def _tokens(raw: str) -> list[str]:
    """Split `cost, security` or `1 2` into tokens."""
    return [token for token in re.split(r"[,\s]+", raw.strip()) if token]


def _select(raw: str) -> tuple[Module, ...]:
    """Turn picker input - numbers, keys, or `all` - into modules."""
    options = available_modules()
    wanted: list[str] = []
    for token in _tokens(raw):
        if token.isdigit():
            index = int(token)
            if not 1 <= index <= len(options):
                raise ModuleError(f"There's no module {index} in the list.")
            wanted.append(options[index - 1].key)
        else:
            wanted.append(token)
    if not wanted:
        raise ModuleError("Nothing selected.")
    return resolve(wanted)


def _report_selection_error(exc: ModuleError) -> None:
    if isinstance(exc, UnknownModuleError):
        ui.print_error(f"Don't know {_quote(exc.keys)}.")
    elif isinstance(exc, ModuleNotAvailableError):
        ui.print_error(f"{_quote(exc.keys)} isn't available yet.")
    else:
        ui.print_error(str(exc))
    ui.print_hint(f"Available now: {_quote(tuple(m.key for m in available_modules()))}")


def _quote(keys: tuple[str, ...]) -> str:
    return ", ".join(f"'{key}'" for key in keys) if keys else "nothing"


def _abandoned() -> NoReturn:
    """Nobody answered - say so, and point at the non-interactive route."""
    ui.console.print()
    ui.print_error("No answer given, so nothing was written.")
    ui.print_hint("In a script, skip the questions: preflight scan --modules cost --save")
    raise typer.Exit(2)


def _ask(text: str, **kwargs: Any) -> str:
    """Ask a question, and fail helpfully when there's no one to answer."""
    try:
        return ui.ask(text, **kwargs)
    except (EOFError, KeyboardInterrupt, click.Abort):
        _abandoned()


def _interactive() -> bool:
    """Whether there's a person on the other end to answer a question."""
    return sys.stdin.isatty()


def _confirm(text: str, *, default: bool = False) -> bool:
    try:
        return ui.confirm(text, default=default)
    except (EOFError, KeyboardInterrupt, click.Abort):
        return default


def _fail(message: str, hint: str | None = None, code: int = 1) -> NoReturn:
    ui.print_error(message)
    if hint:
        ui.print_hint(hint)
    raise typer.Exit(code)


def _prompt_for_modules() -> tuple[Module, ...]:
    """Ask until the answer resolves to something we can run."""
    default = "1" if available_modules() else None
    while True:
        raw = _ask("Modules to check (number, name, or 'all')", default=default)
        try:
            return _select(raw)
        except ModuleError as exc:
            _report_selection_error(exc)
            ui.console.print()


#: Words the permission picker understands on top of numbers and service names.
SELECT_ALL = {"a", "all", "*"}
SELECT_NONE = {"n", "none", "clear"}
PICKER_DONE = {"", "d", "done", "ok", "go", "continue", "y", "yes"}


def _select_services(raw: str, groups: dict[str, tuple[str, ...]]) -> list[str]:
    """Turn `1 3 ec2` into service names, in picker order."""
    names = list(groups)
    chosen: list[str] = []
    for token in _tokens(raw):
        if token.isdigit():
            index = int(token)
            if not 1 <= index <= len(names):
                raise ModuleError(f"There's no permission {index} in the list.")
            chosen.append(names[index - 1])
        elif token.lower() in groups:
            chosen.append(token.lower())
        else:
            raise ModuleError(f"Don't know the service '{token}'.")
    # Deduplicated: a service named twice in one answer still toggles once.
    return list(dict.fromkeys(chosen))


def _requested_services(raw: str | None, groups: dict[str, tuple[str, ...]]) -> tuple[str, ...]:
    """Resolve `--services ec2,rds` against what the selected modules declare."""
    if raw is None:
        return tuple(groups)
    wanted = [token.lower() for token in _tokens(raw)]
    if "all" in wanted:
        return tuple(groups)
    unknown = tuple(dict.fromkeys(token for token in wanted if token not in groups))
    if unknown:
        ui.print_error(f"The modules you picked don't use {_quote(unknown)}.")
        ui.print_hint(f"Services they do use: {_quote(tuple(groups))}")
        raise typer.Exit(2)
    if not wanted:
        ui.print_error("No services selected, so there'd be no permissions to grant.")
        ui.print_hint(f"Pick from: {_quote(tuple(groups))}")
        raise typer.Exit(2)
    chosen = set(wanted)
    return tuple(service for service in groups if service in chosen)


ARROW_KEYS = "Up/Down to move, Enter to check or uncheck, 'a' for all, 'n' for none"
TYPED_KEYS = "Toggle by number or name, 'all', 'none', or Enter to continue"

NOTHING_PICKED = "Nothing selected, so there'd be no permissions to grant."


def _prompt_for_services(
    selected: tuple[Module, ...],
    groups: dict[str, tuple[str, ...]],
    start: Sequence[str],
) -> tuple[str, ...]:
    """Let the user switch off services they'd rather not grant.

    Everything starts checked unless `--services` narrowed it, so continuing
    straight away grants exactly what the modules asked for. Arrow keys when
    there's a terminal to read them from, typed answers otherwise, so the
    flow still works down a pipe.
    """
    picker = _arrow_picker if keys.supported() else _typed_picker
    return picker(selected, groups, set(start))


def _arrow_picker(
    selected: tuple[Module, ...],
    groups: dict[str, tuple[str, ...]],
    picked: set[str],
) -> tuple[str, ...]:
    """Up/Down to move, Enter to toggle, Enter on the last row to continue."""
    services = list(groups)
    cursor = 0
    error: str | None = None
    while True:
        _redraw_permissions(selected, groups, picked, error, cursor=cursor, hint=ARROW_KEYS)
        error = None
        try:
            key = keys.read_key()
        except (EOFError, KeyboardInterrupt):
            _abandoned()
        if key == keys.UP:
            cursor = (cursor - 1) % (len(services) + 1)
        elif key == keys.DOWN:
            cursor = (cursor + 1) % (len(services) + 1)
        elif key == "a":
            picked = set(groups)
        elif key == "n":
            picked = set()
        elif key in (keys.ENTER, keys.SPACE):
            # The row under the services is the one that leaves the picker.
            if cursor < len(services):
                picked.symmetric_difference_update({services[cursor]})
            elif picked:
                return tuple(service for service in groups if service in picked)
            else:
                error = NOTHING_PICKED


def _typed_picker(
    selected: tuple[Module, ...],
    groups: dict[str, tuple[str, ...]],
    picked: set[str],
) -> tuple[str, ...]:
    """The same picker for terminals we can't read a single keypress from."""
    error: str | None = None
    while True:
        _redraw_permissions(selected, groups, picked, error, hint=TYPED_KEYS)
        error = None
        raw = _ask("Toggle, 'all', 'none', or Enter to continue", default="", show_default=False)
        token = raw.strip().lower()
        if token in SELECT_ALL:
            picked = set(groups)
            continue
        if token in SELECT_NONE:
            picked = set()
            continue
        if token in PICKER_DONE:
            if picked:
                return tuple(service for service in groups if service in picked)
            error = NOTHING_PICKED
            continue
        try:
            picked.symmetric_difference_update(_select_services(raw, groups))
        except ModuleError as exc:
            error = str(exc)


def _redraw_permissions(
    selected: tuple[Module, ...],
    groups: dict[str, tuple[str, ...]],
    picked: set[str],
    error: str | None,
    *,
    cursor: int | None = None,
    hint: str | None = None,
) -> None:
    ui.clear_screen()
    ui.print_step(2, TOTAL_STEPS, "Choose the permissions")
    ui.print_checking(selected)
    ui.print_permissions(groups, picked, always=BASE_ACTIONS, cursor=cursor, keys=hint)
    if error:
        ui.print_error(error)
        ui.console.print()


def _resolve_target(out: Path | None, save: bool) -> Path | None:
    """Where the template should be written, if anywhere."""
    if out is None:
        return Path(DEFAULT_FILENAME) if save else None
    # A directory means "in here, under the usual name".
    return out / DEFAULT_FILENAME if out.is_dir() else out


def _write_template(path: Path, text: str, *, force: bool, interactive: bool) -> None:
    if path.exists():
        if not path.is_file():
            _fail(f"{path} isn't a file.")
        if not force and not (interactive and _confirm(f"{path} already exists. Overwrite it?")):
            _fail(
                f"{path} already exists, so nothing was written.",
                "Re-run with --force to overwrite it, or --out <path> to write elsewhere.",
            )
    try:
        path.write_text(text, encoding="utf-8")
    except OSError as exc:
        _fail(f"Couldn't write {path}: {exc.strerror or exc}")


DEFAULT_LOOKBACK_DAYS = 14


def _short(path: Path) -> str:
    """A path relative to where you ran the command, if it is one."""
    try:
        return f"./{path.resolve().relative_to(Path.cwd())}"
    except ValueError:
        return str(path)


#: Where a finished report can go. One of these, not a combination: the
#: terminal report and the PDF are the same report, and nobody wants to read
#: it twice. Order is the order they're offered in, and the first is the
#: default - which keeps a plain `preflight scan` doing what it did before.
FORMATS: tuple[tuple[str, str, str], ...] = (
    ("terminal", "Terminal", "read it here, a section at a time"),
    ("pdf", "PDF", "a file you can read later or send someone"),
)

TERMINAL, PDF = (key for key, _name, _blurb in FORMATS)


@dataclass(frozen=True)
class Delivery:
    """What a finished scan should produce."""

    format: str = TERMINAL
    json: bool = True
    #: A Markdown copy as well, for an issue or a ticket. Only ever asked
    #: for with --markdown, so it's never a question.
    markdown: bool = False
    #: A web page as well, to search and filter. Asked for with --html, and
    #: never a question, for the same reason.
    html: bool = False

    @property
    def as_pdf(self) -> bool:
        return self.format == PDF


def _prompt_for_delivery(*, json_wanted: bool) -> Delivery:
    """Ask where the report should go, and whether to keep the JSON too.

    Asked before the account is read rather than after, so a scan nobody is
    watching finishes by writing files instead of stopping on a question
    with the findings still only in memory.
    """
    chosen = _prompt_for_format()
    ui.console.print()
    keep_json = json_wanted and _confirm("Save the JSON export as well?", default=True)
    ui.console.print()
    return Delivery(format=chosen, json=keep_json)


def _prompt_for_format() -> str:
    """One format: the arrow keys where we can read them, typed otherwise."""
    if keys.supported():
        return _arrow_format_picker()
    ui.print_formats(FORMATS, 0)
    names = [key for key, _name, _blurb in FORMATS]
    answer = _ask("Report as", default=TERMINAL, choices=names)
    return answer.strip().lower()


def _arrow_format_picker() -> str:
    """Up/Down to move, Enter to choose, redrawn in place as the cursor moves."""
    cursor = 0
    drawn = 0
    while True:
        drawn = ui.print_formats(FORMATS, cursor, rewind=drawn)
        try:
            key = keys.read_key()
        except (EOFError, KeyboardInterrupt):
            _abandoned()
        if key == keys.UP:
            cursor = (cursor - 1) % len(FORMATS)
        elif key == keys.DOWN:
            cursor = (cursor + 1) % len(FORMATS)
        elif key in (keys.ENTER, keys.SPACE):
            ui.print_chose(FORMATS[cursor][1])
            return FORMATS[cursor][0]


def _resolve_delivery(*, as_pdf: bool, terminal: bool, no_json: bool, ask: bool) -> Delivery:
    """What to produce: what the flags said, or what the questions settle.

    A flag for either half of it answers that half, so `--pdf` on its own
    still asks about the JSON and `--no-json` on its own still asks where
    the report goes. With nothing to ask on - a pipe, CI, `--yes` - the
    defaults are what they have always been: the terminal, and the JSON.
    """
    if as_pdf and terminal:
        _fail("--pdf and --terminal ask for different things.", code=2)
    if not ask:
        return Delivery(format=PDF if as_pdf else TERMINAL, json=not no_json)
    if as_pdf or terminal:
        chosen = PDF if as_pdf else TERMINAL
        keep_json = not no_json and _confirm("Save the JSON export as well?", default=True)
        ui.console.print()
        return Delivery(format=chosen, json=keep_json)
    return _prompt_for_delivery(json_wanted=not no_json)


def _deliver(result: Any, out: Path | None, delivery: Delivery) -> None:
    """Write whatever was asked for, say what we found, and where it went.

    Files are written before anything is printed, so the line that names one
    is a fact rather than an intention.
    """
    from preflight.core import markdown, paper, report, webpage

    directory = out or Path.cwd()
    json_path = report.write(result, directory) if delivery.json else None
    markdown_path = markdown.write(result, directory) if delivery.markdown else None
    html_path = webpage.write(result, directory) if delivery.html else None
    if delivery.as_pdf:
        written = paper.write(result, directory)
        ui.print_delivered(
            result,
            pdf_path=_short(written.path),
            json_path=_short(json_path) if json_path else None,
            pages=written.pages,
        )
    else:
        ui.show_report(result, json_path=_short(json_path) if json_path else None)
        if json_path:
            again = f"preflight report {shlex.quote(_short(json_path))} --pdf"
            ui.print_hint(f"As a PDF, without scanning again: {again}")
    if markdown_path:
        ui.print_markdown_written(_short(markdown_path))
    if html_path:
        ui.print_html_written(_short(html_path))
    ui.print_scan_footer(result.seconds)


#: How long the sample dwells on each check before printing its line. The
#: demo has no account to read, so the pacing is the only thing standing
#: between the reader and nine lines in a single frame.
DEMO_PACE = 0.4


@app.command()
def demo(
    out: Annotated[
        Path | None,
        typer.Option("--out", "-o", help="Directory to write the sample JSON export into."),
    ] = None,
    no_json: Annotated[
        bool,
        typer.Option("--no-json", help="Print the sample report without writing the JSON export."),
    ] = False,
    as_pdf: Annotated[
        bool,
        typer.Option("--pdf", help="Write the sample report as a PDF instead of printing it."),
    ] = False,
    terminal: Annotated[
        bool,
        typer.Option("--terminal", help="Print the sample report here, without asking."),
    ] = False,
    as_markdown: Annotated[
        bool,
        typer.Option("--markdown", help="Write the sample report as Markdown too."),
    ] = False,
    as_html: Annotated[
        bool,
        typer.Option("--html", help="Write the sample report as a web page too."),
    ] = False,
) -> None:
    """Print a sample report, with no AWS account and no credentials.

    The sample is produced by running the real checks against a made-up
    account, so what you see is what the tool actually does - including the
    cases it deliberately stays quiet about.
    """
    ui.print_banner()

    from preflight import demo as sample
    from preflight.core.scan import ScanProgress

    ui.console.print(
        "  [dim]Sample data for a made-up account. No AWS calls, no credentials.[/dim]\n"
    )

    delivery = replace(
        _resolve_delivery(
            as_pdf=as_pdf,
            terminal=terminal,
            no_json=no_json,
            ask=_interactive(),
        ),
        markdown=as_markdown,
        html=as_html,
    )

    def starting(check: Any, status: Any) -> None:
        status.update(f"[dim]{check.title}...[/dim]")
        ui.pause(DEMO_PACE)

    try:
        with ui.scanning("Reading the sample account") as status:
            progress = ScanProgress(
                on_check_start=lambda check: starting(check, status),
                on_check_done=lambda outcome: ui.print_check_result(outcome.check.title, outcome),
            )
            result = sample.build(progress=progress)
            status.update("[dim]Looking up last month's bill...[/dim]")
            ui.pause(DEMO_PACE)
    except KeyboardInterrupt:
        ui.console.print()
        _fail("Stopped.", code=130)

    # A beat between the last check and the total, so the number lands on a
    # screen the reader has finished with rather than one still filling.
    ui.pause(DEMO_PACE * 2)
    _deliver(result, out, delivery)


def _modules_for_scan(raw: str | None) -> tuple[Module, ...]:
    """Which modules a scan runs: everything available unless told otherwise."""
    if raw is None:
        return available_modules()
    try:
        return _select(raw)
    except ModuleError as exc:
        _report_selection_error(exc)
        raise typer.Exit(2) from None


def _list_checks(modules: str | None) -> None:
    for module in _modules_for_scan(modules):
        ui.print_checks(module)


def _checks_to_run(selected: tuple[Module, ...], only: str | None) -> tuple[str, ...] | None:
    """Resolve `--only`, or `None` for "all of them"."""
    if only is None:
        return None
    known = {check.key for module in selected for check in module.checks}
    wanted = tuple(dict.fromkeys(_tokens(only)))
    unknown = tuple(key for key in wanted if key not in known)
    if unknown:
        ui.print_error(f"Don't know the check {_quote(unknown)}.")
        ui.print_hint("List them with: preflight scan --list-checks")
        raise typer.Exit(2)
    if not wanted:
        _fail("No checks selected.", "List them with: preflight scan --list-checks", code=2)
    return wanted


def _planned(selected: tuple[Module, ...], only: tuple[str, ...] | None) -> list[Any]:
    """The checks a scan will run, in module order."""
    return [
        check for module in selected for check in module.checks if only is None or check.key in only
    ]


def _command_line(
    *,
    modules: tuple[Module, ...],
    role_arn: str | None,
    profile: str | None,
    regions: str | None,
    days: int,
    only: str | None,
) -> str:
    """The command that reproduces this scan, for the report's header.

    Rebuilt from the resolved options rather than copied out of `sys.argv`,
    so nothing the user happened to type ends up in a file they might share.
    """
    parts = ["preflight scan", f"--modules {','.join(module.key for module in modules)}"]
    if role_arn:
        parts.append(f"--role-arn {role_arn}")
    if profile:
        parts.append(f"--profile {profile}")
    if regions:
        parts.append(f"--region {regions}")
    if only:
        parts.append(f"--only {only}")
    if days != DEFAULT_LOOKBACK_DAYS:
        parts.append(f"--days {days}")
    return " ".join(parts)


def _acceptances(accept_file: Path | None, no_accept: bool) -> tuple[tuple[Any, ...], str]:
    """The account's accepted findings, and where they were read from.

    Read before anything else happens, so a file with a typo in it stops the
    scan while it's still free rather than after the account has been read.
    With no file named, `preflight.toml` in the directory the scan is run
    from is used if it's there; not having one is the ordinary case.
    """
    from preflight.core import accept

    if no_accept:
        if accept_file is not None:
            _fail("--accept-file and --no-accept ask for different things.", code=2)
        return (), ""
    path = accept_file or Path.cwd() / accept.ACCEPT_FILENAME
    if not path.is_file():
        if accept_file is not None:
            _fail(
                f"There's no accept file at {accept_file}.",
                'Create one with: preflight accept <finding> --reason "..."',
                code=2,
            )
        return (), ""
    try:
        return accept.load(path), _short(path)
    except accept.AcceptError as exc:
        _fail(exc.message, exc.hint, code=2)


def _audit(
    *,
    modules: str | None,
    profile: str | None,
    role_arn: str | None,
    external_id: str | None,
    regions: str | None,
    days: int,
    only: str | None,
    out: Path | None,
    no_json: bool,
    as_pdf: bool,
    terminal: bool,
    redact: bool,
    yes: bool,
    accept_file: Path | None = None,
    no_accept: bool = False,
    as_markdown: bool = False,
    as_html: bool = False,
) -> None:
    """Read the account and report on it.

    Everything up to the confirmation is free: resolving credentials and
    asking AWS who we are costs one `GetCallerIdentity`, and we show what
    we're about to read before reading any of it.
    """
    from preflight.core import aws
    from preflight.core.session import identity_caution, open_session, resolve_regions

    if days < 1:
        _fail("--days has to be at least 1.", code=2)

    selected = _modules_for_scan(modules)
    wanted_checks = _checks_to_run(selected, only)
    requested_regions = tuple(_tokens(regions)) if regions else ()
    accepted, accepted_from = _acceptances(accept_file, no_accept)

    try:
        session = open_session(
            profile=profile,
            role_arn=role_arn,
            external_id=external_id,
            region=requested_regions[0] if requested_regions else None,
        )
        identity = session.identity
    except aws.AwsError as exc:
        _fail(exc.message, exc.hint)

    ui.print_target(identity.account_id, identity.arn, session.source)
    caution = identity_caution(identity)
    if caution:
        ui.print_caution(*caution)

    try:
        plan = resolve_regions(session, requested_regions)
    except aws.AwsError as exc:
        _fail(exc.message, exc.hint)

    checks = _planned(selected, wanted_checks)
    ui.print_plan(selected, checks, plan.regions, lookback_days=days, region_note=plan.note)
    if accepted:
        count = len(accepted)
        ui.print_hint(
            f"{accepted_from} accepts {count} {'finding' if count == 1 else 'findings'}: "
            "anything it matches is listed with its reason, and not counted. "
            "--no-accept counts everything.\n"
        )

    # Settled before the account is read, so the last thing asked is still
    # "go" and the scan can finish on its own.
    delivery = replace(
        _resolve_delivery(
            as_pdf=as_pdf,
            terminal=terminal,
            no_json=no_json,
            ask=_interactive() and not yes,
        ),
        markdown=as_markdown,
        html=as_html,
    )

    _confirm_reading("Read the account now?", yes=yes)
    ui.console.print()

    try:
        result = _read_account(
            session,
            plan,
            modules=selected,
            only=wanted_checks,
            days=days,
            command=_command_line(
                modules=selected,
                role_arn=role_arn,
                profile=profile,
                regions=regions,
                days=days,
                only=only,
            ),
        )
    except aws.CredentialsError as exc:
        _fail(exc.message, exc.hint)
    except KeyboardInterrupt:
        ui.console.print()
        _fail("Stopped. Nothing was written.", code=130)

    if accepted:
        result = result.accepting(accepted, source=accepted_from)
    if redact:
        result = result.redact()
    _deliver(result, out, delivery)


def _confirm_reading(question: str, *, yes: bool) -> None:
    """The last question before anything is read, or a line saying nobody was asked."""
    if yes:
        return
    if not _interactive():
        # No one to ask. Say so rather than hanging or quietly assuming.
        ui.print_hint("Nothing to ask on, so going ahead. Use --yes to make that explicit.\n")
    elif not _confirm(question, default=True):
        ui.print_error("Nothing was read.")
        raise typer.Exit(1)


def _read_account(
    session: Any,
    plan: Any,
    *,
    modules: tuple[Module, ...],
    only: tuple[str, ...] | None,
    days: int,
    command: str,
    name: str | None = None,
) -> Any:
    """Run the checks against one account, printing each as it finishes.

    Everything that had to be asked has been by now. What can still go wrong
    - credentials that stop working, somebody pressing Ctrl-C - is the
    caller's to answer, since what's lost depends on what else was read.
    """
    from preflight.core import spend as spend_reader
    from preflight.core.report import Account, ScanResult
    from preflight.core.scan import ScanContext, ScanProgress, run_module

    started = datetime.now(UTC)
    ctx = ScanContext(session, regions=plan.regions, lookback_days=days)
    if plan.note:
        ctx.note(plan.note)

    outcomes: list[Any] = []
    with ui.scanning() as status:
        progress = ScanProgress(
            on_check_start=lambda check: status.update(f"[dim]{check.title}...[/dim]"),
            on_check_done=lambda outcome: ui.print_check_result(outcome.check.title, outcome),
        )
        for module in modules:
            outcomes.extend(run_module(ctx, module, progress=progress, only=only))
        status.update("[dim]Looking up last month's bill...[/dim]")
        spend = _read_spend(session, modules, spend_reader)

    return ScanResult(
        account=Account.of(session.identity, name),
        regions=plan.regions,
        outcomes=tuple(outcomes),
        modules=modules,
        started_at=started,
        finished_at=datetime.now(UTC),
        lookback_days=days,
        credentials=session.source,
        command=command,
        spend=spend,
        notes=tuple(ctx.notes),
    )


@dataclass(frozen=True)
class _Reachable:
    """An account we got into, and everything settled before reading it."""

    entry: Any
    session: Any
    plan: Any
    accepted: tuple[Any, ...]
    accepted_from: str


def _audit_accounts(
    path: Path,
    *,
    modules: str | None,
    regions: str | None,
    days: int,
    only: str | None,
    out: Path | None,
    no_json: bool,
    as_pdf: bool,
    terminal: bool,
    redact: bool,
    yes: bool,
    no_accept: bool,
    as_markdown: bool = False,
    as_html: bool = False,
) -> None:
    """Read every account a file lists, then say what they add up to.

    Every account is signed in to before any is read, so a role that can't
    be assumed is known about while there's still somebody to ask. One that
    fails doesn't stop the others: it's named in the overview, and the
    command exits 1 so a script can tell a partial answer from a whole one.
    """
    from preflight.core import accept, accounts, aws, overview, webpage

    if days < 1:
        _fail("--days has to be at least 1.", code=2)
    if as_pdf and terminal:
        _fail("--pdf and --terminal ask for different things.", code=2)
    selected = _modules_for_scan(modules)
    wanted_checks = _checks_to_run(selected, only)
    requested_regions = tuple(_tokens(regions)) if regions else ()
    try:
        entries = accounts.load(path)
    except accounts.AccountsError as exc:
        _fail(exc.message, exc.hint, code=2)
    # All of them, before the first call to AWS: a typo in the last account's
    # accept file shouldn't be found after the others have been read.
    decisions = {
        entry.name: _acceptances(entry.accept_file, False)
        if entry.accept_file and not no_accept
        else ((), "")
        for entry in entries
    }

    ui.print_heading("Accounts", _short(path))
    ui.console.print()
    reachable, unread = _sign_in(entries, requested_regions, decisions)
    ui.console.print()
    if not reachable:
        _fail("None of the accounts could be read.")

    every_region = sorted({region for account in reachable for region in account.plan.regions})
    ui.print_plan(selected, _planned(selected, wanted_checks), every_region, lookback_days=days)
    if not no_accept and (Path.cwd() / accept.ACCEPT_FILENAME).is_file():
        ui.print_hint(
            f"./{accept.ACCEPT_FILENAME} isn't used here: a finding's ID doesn't say which "
            "account it's in. Give an account its own with accept_file.\n"
        )
    count = len(reachable)
    _confirm_reading(f"Read {count} {'account' if count == 1 else 'accounts'} now?", yes=yes)

    started = datetime.now(UTC)
    scans: list[Any] = []
    for index, account in enumerate(reachable, start=1):
        entry = account.entry
        ui.console.print()
        ui.print_account_start(index, count, entry.name)
        try:
            result = _read_account(
                account.session,
                account.plan,
                modules=selected,
                only=wanted_checks,
                days=days,
                command=_command_line(
                    modules=selected,
                    role_arn=entry.role_arn,
                    profile=entry.profile,
                    regions=",".join(entry.regions or requested_regions) or None,
                    days=days,
                    only=only,
                ),
                name=entry.name,
            )
        except aws.CredentialsError as exc:
            ui.print_account_unread(entry.name, exc.message, exc.hint)
            unread.append(overview.Unread(entry.name, exc.message, exc.hint))
            continue
        except KeyboardInterrupt:
            ui.console.print()
            kept = [file for scan in scans for file in scan.files]
            _fail(
                f"Stopped while reading {entry.name}.",
                f"Already written: {', '.join(kept)}" if kept else "Nothing was written.",
                code=130,
            )
        if account.accepted:
            result = result.accepting(account.accepted, source=account.accepted_from)
        scan = overview.AccountScan(entry.name, result)
        if redact:
            scan = scan.redact(len(scans) + 1)
        files = _write_account(
            scan.result,
            out,
            json=not no_json,
            as_pdf=as_pdf,
            as_markdown=as_markdown,
            as_html=as_html,
        )
        scans.append(replace(scan, files=files))

    if not scans:
        _fail("None of the accounts could be read.")
    if redact:
        unread = [item.redact(number) for number, item in enumerate(unread, len(scans) + 1)]
    together = overview.Overview(
        scans=tuple(scans),
        unread=tuple(unread),
        started_at=started,
        finished_at=datetime.now(UTC),
        command=overview.REDACTED_COMMAND if redact else f"preflight scan --accounts {path.name}",
        redacted=redact,
    )
    json_path = None if no_json else _short(overview.write(together, out or Path.cwd()))
    html_path = _short(webpage.write_overview(together, out or Path.cwd())) if as_html else None
    ui.console.print()
    if terminal:
        for scan in together.ranked():
            ui.print_report(scan.result, paged=False)
    ui.print_overview(together, json_path=json_path)
    if html_path:
        ui.print_html_written(html_path)
    if not as_pdf and not terminal:
        ui.print_hint("For each account's report in full: --pdf, or --terminal to read it here.\n")
    ui.print_scan_footer(together.seconds)
    if together.unread:
        missing = len(together.unread)
        ui.print_error(
            f"{missing} {'account' if missing == 1 else 'accounts'} couldn't be read: "
            f"{overview.names([entry.name for entry in together.unread])}."
        )
        raise typer.Exit(1)


def _sign_in(
    entries: Sequence[Any],
    requested_regions: tuple[str, ...],
    decisions: dict[str, tuple[tuple[Any, ...], str]],
) -> tuple[list[_Reachable], list[Any]]:
    """Get into each account, and say which ones wouldn't have us."""
    from preflight.core import aws
    from preflight.core.overview import Unread
    from preflight.core.session import identity_caution, open_session, resolve_regions

    reachable: list[_Reachable] = []
    unread: list[Any] = []
    seen: dict[str, str] = {}

    def give_up(entry: Any, reason: str, hint: str | None) -> None:
        ui.print_account_unread(entry.name, reason, hint)
        unread.append(Unread(entry.name, reason, hint))

    for entry in entries:
        wanted = entry.regions or requested_regions
        try:
            session = open_session(
                profile=entry.profile,
                role_arn=entry.role_arn,
                external_id=entry.external_id,
                region=wanted[0] if wanted else None,
            )
            identity = session.identity
            plan = resolve_regions(session, wanted)
        except aws.AwsError as exc:
            give_up(entry, exc.message, exc.hint)
            continue
        if identity.account_id in seen:
            # Two profiles can lead to one account, which only AWS can say.
            give_up(
                entry,
                f"It's the same account as {seen[identity.account_id]} ({identity.account_id}).",
                "Reading it again would count everything in it twice. Take one entry out.",
            )
            continue
        seen[identity.account_id] = entry.name
        ui.print_account_row(entry.name, identity.account_id, identity.arn, plan.regions)
        caution = identity_caution(identity)
        if caution and identity.is_root:
            ui.print_caution(*caution)
        if plan.note:
            ui.print_hint(plan.note)
        reachable.append(_Reachable(entry, session, plan, *decisions[entry.name]))
    return reachable, unread


def _write_account(
    result: Any,
    out: Path | None,
    *,
    json: bool,
    as_pdf: bool,
    as_markdown: bool = False,
    as_html: bool = False,
) -> tuple[str, ...]:
    """One account's files, written as soon as it's read.

    Not saved up for the end: somebody who stops after three accounts of
    five keeps the three.
    """
    from preflight.core import markdown, paper, report, webpage

    directory = out or Path.cwd()
    files = []
    if as_pdf:
        files.append(_short(paper.write(result, directory).path))
    if as_markdown:
        files.append(_short(markdown.write(result, directory)))
    if as_html:
        files.append(_short(webpage.write(result, directory)))
    if json:
        files.append(_short(report.write(result, directory)))
    return tuple(files)


def _read_spend(session: Any, modules: tuple[Module, ...], reader: Any) -> Any:
    """Last month's bill, if any selected module asked for the permission."""
    declared = {action for module in modules for action in module.iam_actions}
    if reader.ACTION not in declared:
        return None
    return reader.read(session)


@app.command()
def scan(
    modules: Annotated[
        str | None,
        typer.Option(
            "--modules",
            "-m",
            metavar="KEYS",
            help="Modules to include, comma-separated (e.g. 'cost' or 'all'). Skips the questions.",
        ),
    ] = None,
    services: Annotated[
        str | None,
        typer.Option(
            "--services",
            "-s",
            metavar="SERVICES",
            help="Narrow the role to these AWS services, comma-separated (e.g. 'ec2,rds'). "
            "Defaults to everything the selected modules need.",
            show_default=False,
        ),
    ] = None,
    save: Annotated[
        bool,
        typer.Option("--save", help=f"Write the role template to ./{DEFAULT_FILENAME}."),
    ] = False,
    out: Annotated[
        Path | None,
        typer.Option(
            "--out",
            "-o",
            help="Where to write: the role template's path, or the directory "
            "the report and the JSON export go in when you're scanning.",
            show_default=False,
        ),
    ] = None,
    show: Annotated[
        bool, typer.Option("--print", help="Write the role template to stdout.")
    ] = False,
    force: Annotated[
        bool, typer.Option("--force", help="Overwrite the output file if it exists.")
    ] = False,
    list_modules: Annotated[
        bool, typer.Option("--list-modules", help="List the modules and exit.")
    ] = False,
    profile: Annotated[
        str | None,
        typer.Option(help="AWS profile to scan with. Implies a scan rather than a role."),
    ] = None,
    region: Annotated[
        str | None,
        typer.Option(
            metavar="REGIONS",
            help="Regions to scan, comma-separated. Defaults to every region the "
            "account has enabled.",
            show_default=False,
        ),
    ] = None,
    role_arn: Annotated[
        str | None,
        typer.Option(help="Read-only role to assume and scan with. The recommended way."),
    ] = None,
    external_id: Annotated[
        str | None,
        typer.Option(help="External ID, if the role's trust policy requires one."),
    ] = None,
    accounts: Annotated[
        Path | None,
        typer.Option(
            "--accounts",
            metavar="PATH",
            help="Scan every account listed in this file, and add them up. See docs/accounts.md.",
            show_default=False,
        ),
    ] = None,
    current: Annotated[
        bool,
        typer.Option(
            "--current",
            help="Scan with whatever credentials are already in the environment "
            "(CloudShell, env vars, an instance role).",
        ),
    ] = False,
    days: Annotated[
        int,
        typer.Option(
            "--days",
            metavar="N",
            help="How many days of usage metrics the idle checks look at.",
        ),
    ] = DEFAULT_LOOKBACK_DAYS,
    only: Annotated[
        str | None,
        typer.Option(
            "--only",
            metavar="CHECKS",
            help="Run only these checks, comma-separated. See --list-checks.",
            show_default=False,
        ),
    ] = None,
    list_checks: Annotated[
        bool, typer.Option("--list-checks", help="List the individual checks and exit.")
    ] = False,
    no_json: Annotated[
        bool,
        typer.Option("--no-json", help="Don't write the JSON export."),
    ] = False,
    as_pdf: Annotated[
        bool,
        typer.Option(
            "--pdf",
            help="Write the report as a PDF instead of reading it in the terminal.",
        ),
    ] = False,
    terminal: Annotated[
        bool,
        typer.Option("--terminal", help="Read the report in the terminal, without asking."),
    ] = False,
    as_markdown: Annotated[
        bool,
        typer.Option(
            "--markdown",
            help="Write the report as Markdown too, for an issue, a pull request or a ticket.",
        ),
    ] = False,
    as_html: Annotated[
        bool,
        typer.Option(
            "--html",
            help="Write the report as a web page too, to search and filter in a browser.",
        ),
    ] = False,
    redact: Annotated[
        bool,
        typer.Option(
            "--redact",
            help="Replace account and resource identifiers with stable pseudonyms.",
        ),
    ] = False,
    yes: Annotated[
        bool, typer.Option("--yes", "-y", help="Don't ask before reading the account.")
    ] = False,
    accept_file: Annotated[
        Path | None,
        typer.Option(
            "--accept-file",
            metavar="PATH",
            help="The findings this account has accepted. "
            "Default: ./preflight.toml, if there is one.",
            show_default=False,
        ),
    ] = None,
    no_accept: Annotated[
        bool,
        typer.Option("--no-accept", help="Count every finding, accepted or not."),
    ] = False,
) -> None:
    """Generate the read-only IAM role, or scan an account with it.

    With no credentials given, this runs entirely offline and produces a
    CloudFormation template you can read before you deploy it, granting only
    the Get/List/Describe actions the modules you picked declare.

    Give it `--role-arn` (or `--profile`, or `--current`) and it runs the
    checks instead, and prints you a report. `--accounts` does that for
    every account in a file, and adds them up.
    """
    ui.print_banner()

    if list_modules:
        ui.print_modules(REGISTRY)
        ui.console.print(
            "Generate the role for one: [bold]preflight scan --modules cost --save[/bold]"
        )
        raise typer.Exit()

    if list_checks:
        _list_checks(modules)
        raise typer.Exit()

    if accounts is not None or role_arn or profile or current:
        # Flags that only mean something when generating a role. Say so
        # rather than ignoring them, so nobody thinks --save wrote a report.
        unused = [
            flag
            for flag, given in (
                ("--save", save),
                ("--print", show),
                ("--force", force),
                ("--services", services is not None),
            )
            if given
        ]
        if unused:
            ui.print_hint(
                f"{', '.join(unused)} only applies when generating a role, "
                "so it was ignored here.\n"
            )
        if accounts is not None:
            # These say how to get into one account, which is what each entry
            # in the file is for. Picking a winner would scan the wrong thing.
            for flag, given, instead in (
                ("--role-arn", role_arn, "role_arn"),
                ("--profile", profile, "profile"),
                ("--current", current, "profile or role_arn"),
                ("--external-id", external_id, "external_id"),
                ("--accept-file", accept_file, "accept_file"),
            ):
                if given:
                    _fail(
                        f"{flag} is about one account, and --accounts is about several.",
                        f"Put it in {accounts} instead, as the account's {instead}.",
                        code=2,
                    )
            _audit_accounts(
                accounts,
                modules=modules,
                regions=region,
                days=days,
                only=only,
                out=out,
                no_json=no_json,
                as_pdf=as_pdf,
                terminal=terminal,
                redact=redact,
                yes=yes,
                no_accept=no_accept,
                as_markdown=as_markdown,
                as_html=as_html,
            )
            return
        _audit(
            modules=modules,
            profile=profile,
            role_arn=role_arn,
            external_id=external_id,
            regions=region,
            days=days,
            only=only,
            out=out,
            no_json=no_json,
            as_pdf=as_pdf,
            terminal=terminal,
            redact=redact,
            yes=yes,
            accept_file=accept_file,
            no_accept=no_accept,
            as_markdown=as_markdown,
            as_html=as_html,
        )
        return

    # The other direction: flags about a report, with no scan to report on.
    # Named rather than ignored, so nobody waits for a PDF of a role template.
    for flag, given in (
        ("--region", bool(region)),
        ("--pdf", as_pdf),
        ("--terminal", terminal),
        ("--markdown", as_markdown),
        ("--html", as_html),
        ("--accept-file", accept_file is not None),
        ("--no-accept", no_accept),
    ):
        if given:
            ui.print_hint(
                f"{flag} only applies to a scan. Add --role-arn (or --profile) to run one.\n"
            )

    interactive = modules is None

    ui.print_step(1, TOTAL_STEPS, "Choose what to check")
    if interactive:
        ui.print_modules(REGISTRY)
        selected = _prompt_for_modules()
    else:
        try:
            selected = _select(modules)
        except ModuleError as exc:
            _report_selection_error(exc)
            raise typer.Exit(2) from None

    # Step 2 gets a screen of its own: the picker is something you read and
    # change, not something you scroll back through.
    groups = selectable_services(selected)
    requested = _requested_services(services, groups)
    if interactive:
        chosen_services = _prompt_for_services(selected, groups, requested)
        ui.clear_screen()
    else:
        ui.print_step(2, TOTAL_STEPS, "Review the permissions")
        chosen_services = requested
        ui.print_checking(selected)
        ui.print_permissions(groups, set(chosen_services), always=BASE_ACTIONS)

    narrowed = tuple(chosen_services) if set(chosen_services) != set(groups) else None
    actions = collect_actions(selected, narrowed)
    template = render_role_template(selected, services=narrowed)

    ui.print_step(3, TOTAL_STEPS, "Save the template")
    ui.print_selection(selected, actions)
    target = _resolve_target(out, save)
    to_stdout = show

    if interactive and not to_stdout and target is None:
        ui.print_save_hint(DEFAULT_FILENAME)
        answer = _ask("Save to", default=DEFAULT_FILENAME)
        target = _resolve_target(Path(answer.strip() or DEFAULT_FILENAME), True)
    elif target is None and not to_stdout:
        # Non-interactive with no destination: stdout is the useful default.
        to_stdout = True

    if to_stdout:
        ui.emit_template(template)
    if target is not None:
        _write_template(target, template, force=force, interactive=interactive)
        ui.print_saved(str(target), actions)
        ui.print_next_steps(str(target))


@app.command()
def diff(
    before: Annotated[
        Path | None,
        typer.Argument(help="The earlier scan's JSON export. Default: the second-newest."),
    ] = None,
    after: Annotated[
        Path | None,
        typer.Argument(help="The later scan's JSON export. Default: the newest."),
    ] = None,
    directory: Annotated[
        Path | None,
        typer.Option(
            "--in",
            help="Where to look for exports when they aren't both named. Default: here.",
        ),
    ] = None,
    account: Annotated[
        str | None,
        typer.Option(
            "--account",
            metavar="NAME",
            help="Compare this account's last two scans: its ID, or its name in the accounts file.",
            show_default=False,
        ),
    ] = None,
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Also print the comparison as JSON on stdout."),
    ] = False,
    fail_on_new: Annotated[
        bool,
        typer.Option(
            "--fail-on-new",
            help="Exit 1 if the later scan found anything the earlier one didn't.",
        ),
    ] = False,
) -> None:
    """Compare two scans of one account: what got fixed, and what's new.

    Reads two JSON exports a scan already wrote. No AWS calls, no
    credentials. Name both, name the earlier one and let it find the
    newest scan since, or name neither and it compares the last two scans
    in this directory. --fail-on-new makes it a CI gate. A finding the
    later scan didn't look for - a skipped check, a region left out - is
    never counted as fixed.
    """
    from preflight.core.compare import CompareError, compare, latest_pair, load

    ui.print_banner()
    if account and before is not None:
        _fail(
            "--account finds the exports to compare, and you've named one.",
            "Give one or the other.",
            code=2,
        )
    try:
        if before is not None and after is not None:
            first, second = load(before), load(after)
        else:
            first, second = latest_pair(
                directory or Path.cwd(),
                load(before) if before is not None else None,
                account=account,
            )
            ui.print_hint(
                f"Comparing {_short(first.path) if first.path else 'the earlier scan'} "
                f"with {_short(second.path) if second.path else 'the later one'}.\n"
            )
        comparison = compare(first, second)
    except CompareError as exc:
        _fail(str(exc), exc.hint, code=2)
    ui.print_comparison(comparison)
    if as_json:
        ui.payload.out(comparison.to_json(), end="", highlight=False)
    if fail_on_new and comparison.new:
        count = len(comparison.new)
        ui.print_error(
            f"{count} new {'finding' if count == 1 else 'findings'} since the last scan."
        )
        raise typer.Exit(1)


@app.command()
def history(
    directory: Annotated[
        Path | None,
        typer.Option("--in", help="Where the scans' JSON exports are. Default: here."),
    ] = None,
    account: Annotated[
        str | None,
        typer.Option(
            "--account",
            metavar="NAME",
            help="Follow this account: its ID, or its name in the accounts file. "
            "Default: the last one scanned.",
            show_default=False,
        ),
    ] = None,
    last: Annotated[
        int,
        typer.Option("--last", min=1, help="How many scans to show. Every scan is counted."),
    ] = 12,
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Also print every scan and finding as JSON on stdout."),
    ] = False,
) -> None:
    """Follow one account through every scan you've kept.

    Reads the JSON exports in a directory. No AWS calls, no credentials.
    Shows what each scan found, fixed and added, what was fixed and came
    back, and what has been open longest. A scan that didn't look for a
    finding - a skipped check, a region left out - never counts as fixing it.
    """
    from preflight.core.compare import CompareError
    from preflight.core.history import load

    ui.print_banner()
    try:
        found = load(directory or Path.cwd(), account)
    except CompareError as exc:
        _fail(str(exc), exc.hint, code=2)
    ui.print_history(found, last=last)
    if as_json:
        ui.payload.out(found.to_json(), end="", highlight=False)


@app.command()
def report(
    export: Annotated[
        Path | None,
        typer.Argument(
            help="The scan's JSON export. Default: the newest one here.", show_default=False
        ),
    ] = None,
    directory: Annotated[
        Path | None,
        typer.Option(
            "--in", help="Where to look for the newest export when none is named. Default: here."
        ),
    ] = None,
    account: Annotated[
        str | None,
        typer.Option(
            "--account",
            metavar="NAME",
            help="Open this account's newest scan: its ID, or its name in the accounts file.",
            show_default=False,
        ),
    ] = None,
    as_pdf: Annotated[
        bool, typer.Option("--pdf", help="Write it as a PDF instead of printing it.")
    ] = False,
    terminal: Annotated[
        bool, typer.Option("--terminal", help="Print it here. This is the default.")
    ] = False,
    redact: Annotated[
        bool,
        typer.Option(
            "--redact", help="Replace account and resource identifiers with stable pseudonyms."
        ),
    ] = False,
    as_json: Annotated[
        bool, typer.Option("--json", help="With --redact, write the redacted JSON export too.")
    ] = False,
    as_markdown: Annotated[
        bool,
        typer.Option(
            "--markdown", help="Write it as Markdown too, for an issue, a pull request or a ticket."
        ),
    ] = False,
    as_html: Annotated[
        bool,
        typer.Option(
            "--html", help="Write it as a web page too, to search and filter in a browser."
        ),
    ] = False,
    out: Annotated[
        Path | None,
        typer.Option("--out", "-o", help="Directory to write files into. Default: here."),
    ] = None,
) -> None:
    """Open a scan you've already made: the same report, or a PDF of it.

    Reads the JSON export the scan wrote. No AWS calls, no credentials, and
    the report is the one the scan made, as of the day it ran. Name an
    export, or name none and it opens the newest in this directory.

    --markdown writes a copy to paste into an issue or a ticket as well, and
    --html one to open in a browser, where the findings can be searched.
    --redact makes a copy to share, with the account taken out of it. The
    export it was made from is left as it is.
    """
    from preflight.core import markdown, paper, webpage
    from preflight.core import report as report_file
    from preflight.core.compare import CompareError, latest
    from preflight.core.export import ExportError, load

    ui.print_banner()
    if as_pdf and terminal:
        _fail("--pdf and --terminal ask for different things.", code=2)
    if as_json and not redact:
        _fail(
            "The export you're opening is the JSON already.",
            "Add --redact to write a copy with the account taken out of it.",
            code=2,
        )
    if export is not None:
        for flag, given in (("--in", directory is not None), ("--account", account is not None)):
            if given:
                _fail(
                    f"{flag} finds the export to open, and you've named one.",
                    "Give one or the other.",
                    code=2,
                )
    try:
        path = export or latest(directory or Path.cwd(), account)
        result = load(path)
    except (CompareError, ExportError) as exc:
        _fail(str(exc), exc.hint, code=2)

    when = result.finished_at.strftime("%Y-%m-%d %H:%M UTC")
    ui.print_hint(f"Opening {_short(path)}, scanned {when}.")
    if redact:
        if result.redacted:
            # Again would renumber the pseudonyms, and lose what they stood for.
            ui.print_hint("It was redacted when it was made, so it's left as it is.")
            as_json = False
        else:
            result = result.redact()

    target = out or Path.cwd()
    try:
        json_path = _short(report_file.write(result, target)) if as_json else None
        written = paper.write(result, target) if as_pdf else None
        markdown_path = _short(markdown.write(result, target)) if as_markdown else None
        html_path = _short(webpage.write(result, target)) if as_html else None
    except OSError as exc:
        _fail(f"Couldn't write into {target} ({exc.strerror or exc}).")
    if written:
        ui.print_delivered(
            result, pdf_path=_short(written.path), json_path=json_path, pages=written.pages
        )
    else:
        ui.show_report(result, json_path=json_path)
    if markdown_path:
        ui.print_markdown_written(markdown_path)
    if html_path:
        ui.print_html_written(html_path)
    ui.print_reopened_footer(None if result.redacted else _short(path))


@app.command()
def runbook(
    which: Annotated[
        list[str] | None,
        typer.Argument(
            metavar="[FINDING]...",
            help="Only these: a resource, a check, part of a finding's ID, or a pattern like "
            "'cost/*'. Default: everything open.",
            show_default=False,
        ),
    ] = None,
    scan_file: Annotated[
        Path | None,
        typer.Option(
            "--scan", help="The scan's JSON export. Default: the newest one here.", dir_okay=False
        ),
    ] = None,
    directory: Annotated[
        Path | None,
        typer.Option(
            "--in", help="Where to look for the newest export when none is named. Default: here."
        ),
    ] = None,
    account: Annotated[
        str | None,
        typer.Option(
            "--account",
            metavar="NAME",
            help="Use this account's newest scan: its ID, or its name in the accounts file.",
            show_default=False,
        ),
    ] = None,
    severity: Annotated[
        str | None,
        typer.Option(
            "--severity", metavar="LEVEL", help="Only findings at least this severe: high, medium."
        ),
    ] = None,
    to_stdout: Annotated[
        bool, typer.Option("--print", help="Print it on stdout instead of writing a file.")
    ] = False,
    as_json: Annotated[
        bool, typer.Option("--json", help="Print it on stdout as JSON instead of writing a file.")
    ] = False,
    out: Annotated[
        Path | None,
        typer.Option("--out", "-o", help="Directory to write the file into. Default: here."),
    ] = None,
) -> None:
    """Write down the AWS commands that would fix what a scan found.

    Preflight runs none of them, and couldn't: they're for you to read, fill
    in and run yourself, one at a time. Each says whether it only looks,
    changes something, or can't be undone, and how to take it back.

    Reads the JSON export a scan wrote. No AWS calls, no credentials.
    Findings you've accepted are left out.
    """
    from preflight.core.compare import CompareError, latest
    from preflight.core.export import ExportError, load
    from preflight.core.findings import Severity
    from preflight.runbook import document

    ui.print_banner()
    if to_stdout and as_json:
        _fail("--print and --json ask for different things.", code=2)
    if out is not None and (to_stdout or as_json):
        _fail("--out is where to write the file, and --print and --json don't write one.", code=2)
    if scan_file is not None and (directory is not None or account is not None):
        _fail(
            "--in and --account find the export to use, and you've named one.",
            "Give one or the other.",
            code=2,
        )
    at_least = None
    if severity is not None:
        try:
            at_least = Severity(severity.strip().lower())
        except ValueError:
            _fail(f"'{severity}' isn't a severity.", "Use high, medium or low.", code=2)
    try:
        path = scan_file or latest(directory or Path.cwd(), account)
        made = document.build(load(path), which=which or (), at_least=at_least)
    except (CompareError, ExportError, document.RunbookError) as exc:
        _fail(str(exc), exc.hint, code=2)

    if as_json:
        ui.payload.out(made.to_json(), end="", highlight=False)
        return
    if to_stdout:
        ui.payload.out(document.markdown(made), end="", highlight=False)
        return
    written = None
    if made.entries or made.by_hand:
        target = out or Path.cwd()
        try:
            written = _short(document.write(made, target))
        except OSError as exc:
            _fail(f"Couldn't write into {target} ({exc.strerror or exc}).")
    ui.print_runbook(made, source=_short(path), path=written)


def _latest_findings(
    directory: Path, account: str | None = None
) -> tuple[list[dict[str, Any]], str] | None:
    """The newest export's findings - open and accepted - and when it was written."""
    from preflight.core.compare import CompareError, exports_in, exports_of

    try:
        found = exports_of(directory, account) if account else exports_in(directory)
    except CompareError as exc:
        _fail(str(exc), exc.hint, code=2)
    if not found:
        return None
    newest = found[-1]
    return [*newest.findings.values(), *newest.accepted.values()], newest.label


def _is_pattern(text: str) -> bool:
    return "*" in text or "?" in text


def _looks_like_an_id(text: str) -> bool:
    """`module/check/region/resource`: enough slashes to be a whole ID."""
    return text.count("/") >= 3


def _resolve_finding(needle: str, known: list[dict[str, Any]] | None) -> tuple[str, str | None]:
    """What was typed, as a finding ID, and the finding's title if we know it.

    Nobody types a whole ID, so anything that picks out one finding in the
    latest scan will do: part of the ID, the resource's ID, its name.
    Something that picks out several is refused with the list, because
    accepting the wrong one is worse than being asked again.
    """
    if known is None:
        if _looks_like_an_id(needle):
            return needle, None
        _fail(
            f"There's no scan here to look '{needle}' up in.",
            "Run a scan first, point --in at the directory its JSON went to, "
            "or give the finding's ID in full.",
            code=2,
        )
    for item in known:
        if item["id"] == needle:
            return needle, item.get("title")
    wanted = needle.casefold()

    def hit(item: dict[str, Any]) -> bool:
        resource = item.get("resource") or {}
        name = str(resource.get("name") or "").casefold()
        return (
            wanted in str(item["id"]).casefold()
            or wanted == str(resource.get("id", "")).casefold()
            or (bool(name) and wanted in name)
        )

    hits = [item for item in known if hit(item)]
    if len(hits) == 1:
        return str(hits[0]["id"]), hits[0].get("title")
    if hits:
        ui.print_candidates(needle, hits)
        raise typer.Exit(2)
    if _looks_like_an_id(needle):
        ui.print_hint(f"{needle} isn't in the latest scan here. Accepting it as written.\n")
        return needle, None
    _fail(
        f"Nothing in the latest scan matches '{needle}'.",
        "List what's open with: preflight accept",
        code=2,
    )


def _until(until: str | None, days: int | None, today: Any) -> Any:
    """The day an acceptance runs out, from `--until` or `--days`."""
    from datetime import date, timedelta

    if until is not None and days is not None:
        _fail("--until and --days both say when it runs out. Give one.", code=2)
    if days is not None:
        if days < 1:
            _fail("--days has to be at least 1.", code=2)
        return today + timedelta(days=days)
    if until is None:
        return None
    try:
        chosen = date.fromisoformat(until.strip())
    except ValueError:
        _fail(f"'{until}' isn't a date.", "Write it as --until 2027-03-01.", code=2)
    if chosen < today:
        _fail(
            f"{until} has already passed, so that would accept nothing.",
            "Give a date ahead of today, or leave --until out to accept it for good.",
            code=2,
        )
    return chosen


@app.command()
def accept(
    finding: Annotated[
        str | None,
        typer.Argument(
            help="The finding to accept: its ID, anything that picks it out of the "
            "latest scan, or a pattern ('cost/*'). Leave out to list.",
            show_default=False,
        ),
    ] = None,
    reason: Annotated[
        str | None,
        typer.Option("--reason", "-r", help="Why it's being accepted. Printed in the report."),
    ] = None,
    until: Annotated[
        str | None,
        typer.Option(
            "--until",
            metavar="YYYY-MM-DD",
            help="The last day it's accepted. After that it counts again.",
        ),
    ] = None,
    days: Annotated[
        int | None,
        typer.Option("--days", metavar="N", help="Accept it for N days from today instead."),
    ] = None,
    by: Annotated[
        str | None, typer.Option("--by", help="Who decided. Printed next to the reason.")
    ] = None,
    remove: Annotated[
        bool, typer.Option("--remove", help="Take the finding's entry out instead.")
    ] = False,
    file: Annotated[
        Path | None,
        typer.Option("--file", "-f", help="The accept file. Default: ./preflight.toml."),
    ] = None,
    directory: Annotated[
        Path | None,
        typer.Option("--in", help="Where the latest scan's JSON export is. Default: here."),
    ] = None,
    account: Annotated[
        str | None,
        typer.Option(
            "--account",
            metavar="NAME",
            help="Look in this account's latest scan: its ID, or its name in the accounts file.",
            show_default=False,
        ),
    ] = None,
) -> None:
    """Accept a finding: keep it in the report, with a reason, out of the totals.

    For the findings you've decided to live with, when tagging the resource
    preflight:ignore isn't possible - a finding about the whole account, or
    an account you can only read. Writes an entry to preflight.toml, which a
    scan run from the same directory reads. No AWS calls, no credentials.

    With no finding named, lists what's accepted and what the latest scan
    here left open.
    """
    from datetime import UTC, datetime

    from preflight.core import accept as accept_file

    ui.print_banner()
    path = file or Path.cwd() / accept_file.ACCEPT_FILENAME
    today = datetime.now(UTC).date()
    try:
        entries = accept_file.load(path) if path.is_file() else ()
    except accept_file.AcceptError as exc:
        _fail(exc.message, exc.hint, code=2)
    latest = _latest_findings(directory or Path.cwd(), account)

    if finding is None:
        if remove:
            _fail("--remove needs to be told which finding.", code=2)
        if entries:
            ui.print_acceptances(entries, path=_short(path), today=today)
        else:
            ui.print_hint(f"Nothing is accepted yet: there's no entry in {_short(path)}.\n")
        if latest:
            accepted_now = {entry.finding for entry in entries}
            still_open = [
                item
                for item in latest[0]
                if not any(entry.matches(item["id"]) for entry in entries)
                and item["id"] not in accepted_now
            ]
            if still_open:
                ui.print_acceptable(still_open, label=latest[1])
        ui.print_hint('Accept one with: preflight accept <finding> --reason "..."')
        return

    finding = finding.strip()
    if remove:
        targets = [entry.finding for entry in entries if entry.finding == finding] or [
            entry.finding for entry in entries if finding.casefold() in entry.finding.casefold()
        ]
        if not targets:
            _fail(
                f"Nothing in {_short(path)} accepts '{finding}'.",
                "List the entries with: preflight accept",
                code=2,
            )
        if len(targets) > 1:
            _fail(
                f"'{finding}' matches {len(targets)} entries: {', '.join(targets)}.",
                "Name one in full.",
                code=2,
            )
        try:
            accept_file.remove(path, targets[0])
        except accept_file.AcceptError as exc:
            _fail(exc.message, exc.hint, code=2)
        ui.console.print(f"[green]ok[/green] {targets[0]} is no longer accepted.")
        ui.print_hint("It counts again from the next scan.")
        return

    matched: int | None = None
    title: str | None = None
    if _is_pattern(finding):
        if latest:
            probe = accept_file.Acceptance(finding, "-")
            matched = sum(1 for item in latest[0] if probe.matches(item["id"]))
    else:
        finding, title = _resolve_finding(finding, latest[0] if latest else None)

    last_day = _until(until, days, today)
    if reason is None or not reason.strip():
        if not _interactive():
            _fail(
                "An acceptance needs a reason: it's what the report prints instead.",
                'Add --reason "why this is fine".',
                code=2,
            )
        reason = _ask(f"Why is {finding} being accepted?")
        if not reason.strip():
            _fail("No reason given, so nothing was written.", code=2)

    entry = accept_file.Acceptance(
        finding=finding,
        reason=reason.strip(),
        until=last_day,
        by=by.strip() if by and by.strip() else None,
    )
    try:
        accept_file.add(path, entry)
    except accept_file.AcceptError as exc:
        _fail(exc.message, exc.hint, code=2)
    ui.print_accepted_entry(entry, path=_short(path), title=title, matched=matched)


@app.command()
def preview() -> None:
    """Show exactly what would be sent if you opt in to email delivery."""
    typer.echo("preview: not yet implemented")


if __name__ == "__main__":
    app()
