"""Command-line interface entry point."""

from __future__ import annotations

import sys
from pathlib import Path

import click
from rich.console import Console

import pqc_auditor.scanner as scanner_module
from pqc_auditor.reporter import Reporter
from pqc_auditor.rules import VULNERABLE_ALGORITHMS
from pqc_auditor.scanner import Scanner

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@click.command()
@click.argument(
    "path",
    type=click.Path(exists=True, file_okay=False, resolve_path=True),
)
@click.option(
    "--format", "fmt",
    type=click.Choice(["terminal", "json", "markdown"]),
    default="terminal",
    show_default=True,
    help="Output format.",
)
@click.option(
    "--output",
    type=click.Path(),
    default=None,
    metavar="FILE",
    help="Write json/markdown output to FILE instead of stdout.",
)
@click.option(
    "--exclude",
    multiple=True,
    metavar="DIR",
    help="Additional directory name to exclude (repeatable).",
)
@click.option(
    "--min-severity",
    type=click.Choice(["critical", "high", "medium", "low"]),
    default="medium",
    show_default=True,
    help="Ignore findings below this severity level.",
)
@click.option(
    "--mode",
    type=click.Choice(["application", "library"]),
    default="application",
    show_default=True,
    help=(
        "application: skips crypto library internals (recommended for app audits). "
        "library: scans everything including crypto library source."
    ),
)
def audit(path: str, fmt: str, output: str | None, exclude: tuple[str, ...], min_severity: str, mode: str) -> None:
    """Scan a codebase for quantum-vulnerable cryptographic usage."""
    root = Path(path)

    # Apply any extra caller-supplied exclusions to the module-level set
    if exclude:
        scanner_module.EXCLUDED_DIRS.update(exclude)

    scanner = Scanner(root, scan_mode=mode)

    # Count scannable files (separate from scan() to keep Scanner API clean)
    file_count = sum(1 for _ in scanner._iter_files())

    findings = scanner.scan()

    # Filter by --min-severity (keep findings AT or ABOVE the threshold)
    min_order = _SEVERITY_ORDER[min_severity]
    findings = [f for f in findings if _SEVERITY_ORDER.get(f.severity, 99) <= min_order]

    reporter = Reporter(findings, VULNERABLE_ALGORITHMS)

    # When writing structured output to stdout we send the summary to stderr
    # so that piped JSON/Markdown stays machine-readable.
    summary_err = fmt in ("json", "markdown") and output is None

    if fmt == "terminal":
        reporter.print_table(console=Console())

    elif fmt == "json":
        content = reporter.to_json_string()
        if output:
            Path(output).write_text(content, encoding="utf-8")
            click.echo(f"JSON report written to {output}")
        else:
            click.echo(content)

    elif fmt == "markdown":
        content = reporter.to_markdown()
        if output:
            Path(output).write_text(content, encoding="utf-8")
            click.echo(f"Markdown report written to {output}")
        else:
            click.echo(content)

    summary = (
        f"{file_count} file(s) scanned, "
        f"{len(reporter.findings)} finding(s), "
        f"risk score {reporter.score}/100 "
        f"[mode: {mode}]"
    )
    click.echo(summary, err=summary_err)


def main() -> None:
    audit()


if __name__ == "__main__":
    main()
