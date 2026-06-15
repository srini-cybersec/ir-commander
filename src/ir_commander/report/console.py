"""Rich-powered console renderer for interactive triage output."""

from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from ..detect.mitre import technique_name
from ..models import IncidentReport, Severity
from ..timeline import source_breakdown, time_bounds

_SEVERITY_STYLE = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "bold yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}

_VERDICT_STYLE = {
    "CRITICAL": "bold white on red",
    "HIGH_RISK": "bold red",
    "MODERATE": "bold yellow",
    "LOW_RISK": "cyan",
    "CLEAN": "bold green",
}


def render_console(
    report: IncidentReport, console: Console | None = None, timeline_rows: int = 0
) -> None:
    """Print a formatted incident report to the terminal."""
    console = console or Console()
    _render_header(report, console)
    _render_summary(report, console)
    if report.findings:
        _render_findings(report, console)
    else:
        console.print("[green]No findings — artifacts look clean.[/green]")
    if timeline_rows:
        _render_timeline(report, console, timeline_rows)


def _render_header(report: IncidentReport, console: Console) -> None:
    style = _VERDICT_STYLE.get(report.verdict, "bold")
    title = Text("IR-COMMANDER • Incident Triage Report", style="bold cyan")
    body = Text.assemble(
        ("Verdict: ", "bold"),
        (f" {report.verdict} ", style),
        ("    Risk Score: ", "bold"),
        (f"{report.score}/100", style),
    )
    console.print(Panel(body, title=title, border_style="cyan"))


def _render_summary(report: IncidentReport, console: Console) -> None:
    earliest, latest = time_bounds(report.events)
    table = Table(show_header=False, box=None, pad_edge=False)
    table.add_column("k", style="bold")
    table.add_column("v")
    table.add_row("Artifacts parsed", str(len(report.artifacts)))
    table.add_row("Events on timeline", str(len(report.events)))
    table.add_row("Findings", str(len(report.findings)))
    if earliest and latest:
        table.add_row("Time window", f"{earliest.isoformat()}  →  {latest.isoformat()}")
    sources = source_breakdown(report.events)
    if sources:
        table.add_row("Sources", ", ".join(f"{k}={v}" for k, v in sources.items()))
    counts = report.severity_counts
    sev_line = "  ".join(
        f"[{_SEVERITY_STYLE[s]}]{s.value}: {counts[s.value]}[/]"
        for s in Severity
        if counts[s.value]
    )
    if sev_line:
        table.add_row("Severity", sev_line)
    console.print(table)


def _render_findings(report: IncidentReport, console: Console) -> None:
    table = Table(
        title="Findings",
        title_style="bold",
        header_style="bold magenta",
        expand=True,
    )
    table.add_column("Severity", no_wrap=True)
    table.add_column("Rule", no_wrap=True)
    table.add_column("Title")
    table.add_column("ATT&CK", no_wrap=True)
    table.add_column("Events", justify="right")
    for finding in report.findings:
        style = _SEVERITY_STYLE[finding.severity]
        mitre = ", ".join(finding.mitre) if finding.mitre else "-"
        table.add_row(
            Text(finding.severity.value, style=style),
            finding.rule_id,
            finding.title,
            mitre,
            str(len(finding.events)),
        )
    console.print(table)
    # Detail for the most severe findings.
    for finding in report.findings:
        if finding.severity >= Severity.HIGH:
            techniques = (
                ", ".join(f"{t} ({technique_name(t)})" for t in finding.mitre) or "n/a"
            )
            sample = finding.events[0].raw if finding.events else ""
            console.print(
                Panel(
                    Text.assemble(
                        (f"{finding.description}\n\n", ""),
                        ("ATT&CK: ", "bold"),
                        (f"{techniques}\n", ""),
                        ("Remediation: ", "bold"),
                        (f"{finding.remediation}\n", ""),
                        ("Evidence: ", "bold"),
                        (sample, "dim"),
                    ),
                    title=f"[{_SEVERITY_STYLE[finding.severity]}]"
                    f"{finding.rule_id} — {finding.title}[/]",
                    border_style=(
                        "red" if finding.severity == Severity.CRITICAL else "yellow"
                    ),
                )
            )


def _render_timeline(report: IncidentReport, console: Console, rows: int) -> None:
    table = Table(title=f"Timeline (first {rows})", header_style="bold blue")
    table.add_column("Timestamp", no_wrap=True)
    table.add_column("Source", no_wrap=True)
    table.add_column("Message")
    for event in report.events[:rows]:
        ts = event.timestamp.isoformat() if event.timestamp else "(no time)"
        table.add_row(ts, event.source, event.message)
    console.print(table)
