"""Command-line interface for IR-Commander.

Subcommands:

* ``triage``   - parse artifacts, detect threats, score, and report.
* ``timeline`` - print a chronological super-timeline of parsed events.
* ``rules``    - list the built-in detection rule pack.
* ``version``  - print the tool version.
"""

from __future__ import annotations

import sys
from datetime import UTC, datetime

import click
from rich.console import Console
from rich.table import Table

from . import __version__
from .config import Config
from .detect.mitre import technique_name
from .detect.rules import ALL_RULES
from .models import Severity
from .parsers import PARSER_CLASSES, collect_events
from .report import render, render_console
from .timeline import build_timeline
from .triage import run_triage

_SEVERITY_CHOICES = [s.value for s in Severity]
_FORMAT_CHOICES = ["console", "json", "csv", "sarif", "html"]
#: Verdicts that should trigger a non-zero exit at each fail-on threshold.
_FAILING_VERDICTS = {
    Severity.CRITICAL: {"CRITICAL"},
    Severity.HIGH: {"CRITICAL", "HIGH_RISK"},
    Severity.MEDIUM: {"CRITICAL", "HIGH_RISK", "MODERATE"},
    Severity.LOW: {"CRITICAL", "HIGH_RISK", "MODERATE", "LOW_RISK"},
    Severity.INFO: {"CRITICAL", "HIGH_RISK", "MODERATE", "LOW_RISK"},
}


def _default_year() -> int:
    return datetime.now(tz=UTC).year


def _build_config(
    min_severity: str | None,
    fail_on: str | None,
    exclude_rule: tuple[str, ...],
    brute_threshold: int | None,
    host: str | None,
    utc_offset: int | None,
) -> Config:
    config = Config.from_env()
    return config.with_overrides(
        min_severity=Severity.from_name(min_severity) if min_severity else None,
        fail_on=Severity.from_name(fail_on) if fail_on else None,
        excluded_rules=(
            config.excluded_rules | frozenset(exclude_rule) if exclude_rule else None
        ),
        brute_force_threshold=brute_threshold,
        host=host,
        utc_offset_hours=utc_offset,
    )


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(__version__, prog_name="ir-commander")
def cli() -> None:
    """IR-Commander: offline forensic triage and incident timeline engine."""


@cli.command()
@click.argument("paths", nargs=-1, required=True, type=click.Path(exists=True))
@click.option(
    "-f", "--format", "fmt", type=click.Choice(_FORMAT_CHOICES), default="console"
)
@click.option("-o", "--output", type=click.Path(), help="Write report to a file.")
@click.option(
    "--min-severity",
    type=click.Choice(_SEVERITY_CHOICES),
    help="Drop findings below this severity.",
)
@click.option(
    "--fail-on",
    type=click.Choice(_SEVERITY_CHOICES),
    help="Exit non-zero when a finding meets/exceeds this severity.",
)
@click.option("--exclude-rule", multiple=True, help="Rule id to skip (repeatable).")
@click.option(
    "--force-parser",
    type=click.Choice([c.name for c in PARSER_CLASSES]),
    help="Force a parser for all inputs.",
)
@click.option(
    "--assume-year",
    type=int,
    default=None,
    help="Year for timestamp-less syslog (default: current).",
)
@click.option(
    "--utc-offset",
    type=int,
    default=None,
    help="Host UTC offset hours for naive timestamps.",
)
@click.option("--host", default=None, help="Override the host label on events.")
@click.option(
    "--brute-threshold",
    type=int,
    default=None,
    help="Failed-auth count that flags brute force.",
)
@click.option(
    "--timeline",
    "timeline_rows",
    type=int,
    default=0,
    help="Append N timeline rows to console output.",
)
def triage(
    paths: tuple[str, ...],
    fmt: str,
    output: str | None,
    min_severity: str | None,
    fail_on: str | None,
    exclude_rule: tuple[str, ...],
    force_parser: str | None,
    assume_year: int | None,
    utc_offset: int | None,
    host: str | None,
    brute_threshold: int | None,
    timeline_rows: int,
) -> None:
    """Triage one or more artifact files or directories."""
    config = _build_config(
        min_severity, fail_on, exclude_rule, brute_threshold, host, utc_offset
    )
    year = assume_year or _default_year()
    report = run_triage(paths, config, year, force=force_parser)

    if fmt == "console" and not output:
        render_console(report, Console(), timeline_rows=timeline_rows)
    else:
        rendered = render(report, fmt) if fmt != "console" else _plain_summary(report)
        if output:
            with open(output, "w", encoding="utf-8") as handle:
                handle.write(rendered)
            click.echo(f"Report written to {output}")
        else:
            click.echo(rendered)

    sys.exit(_exit_code(report.verdict, config.fail_on))


@cli.command()
@click.argument("paths", nargs=-1, required=True, type=click.Path(exists=True))
@click.option("--limit", type=int, default=100, help="Maximum rows to display.")
@click.option("--assume-year", type=int, default=None)
@click.option("--utc-offset", type=int, default=None)
@click.option("--host", default=None)
def timeline(
    paths: tuple[str, ...],
    limit: int,
    assume_year: int | None,
    utc_offset: int | None,
    host: str | None,
) -> None:
    """Print a chronological super-timeline of parsed events."""
    config = Config.from_env().with_overrides(host=host, utc_offset_hours=utc_offset)
    year = assume_year or _default_year()
    events, _parsed = collect_events(paths, config, year)
    ordered = build_timeline(events)
    console = Console()
    table = Table(
        title=f"Super-timeline ({len(ordered)} events)", header_style="bold blue"
    )
    table.add_column("Timestamp", no_wrap=True)
    table.add_column("Source", no_wrap=True)
    table.add_column("Host", no_wrap=True)
    table.add_column("Message")
    for event in ordered[:limit]:
        ts = event.timestamp.isoformat() if event.timestamp else "(no time)"
        table.add_row(ts, event.source, event.host or "-", event.message)
    console.print(table)
    if len(ordered) > limit:
        console.print(
            f"[dim]... {len(ordered) - limit} more events (raise --limit)[/dim]"
        )


@cli.command()
@click.option(
    "-f", "--format", "fmt", type=click.Choice(["console", "json"]), default="console"
)
def rules(fmt: str) -> None:
    """List the built-in detection rules."""
    if fmt == "json":
        import json

        click.echo(
            json.dumps(
                [
                    {
                        "rule_id": r.rule_id,
                        "title": r.title,
                        "severity": r.severity.value,
                        "mitre": r.mitre,
                        "description": r.description,
                    }
                    for r in ALL_RULES
                ],
                indent=2,
            )
        )
        return
    console = Console()
    table = Table(
        title=f"Built-in rules ({len(ALL_RULES)})", header_style="bold magenta"
    )
    table.add_column("Rule", no_wrap=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Title")
    table.add_column("ATT&CK")
    for rule in ALL_RULES:
        techniques = ", ".join(f"{t} ({technique_name(t)})" for t in rule.mitre)
        table.add_row(rule.rule_id, rule.severity.value, rule.title, techniques)
    console.print(table)


@cli.command()
def version() -> None:
    """Print the IR-Commander version."""
    click.echo(f"ir-commander {__version__}")


def _plain_summary(report: object) -> str:
    rep = report  # narrow type for mypy friendliness
    return f"verdict={rep.verdict} score={rep.score}"  # type: ignore[attr-defined]


def _exit_code(verdict: str, fail_on: Severity | None) -> int:
    """Return 2 when ``verdict`` trips the ``fail_on`` threshold, else 0."""
    if fail_on is None:
        return 0
    return 2 if verdict in _FAILING_VERDICTS[fail_on] else 0


def main() -> None:
    """Console-script entry point."""
    cli()


if __name__ == "__main__":  # pragma: no cover
    main()
