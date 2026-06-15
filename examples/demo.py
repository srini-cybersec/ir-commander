#!/usr/bin/env python3
"""Programmatic demo of the IR-Commander API.

Runs a full triage over the bundled sample incident and prints a concise
summary plus the top findings. Run from the project root:

    python examples/demo.py
"""

from __future__ import annotations

import os

from ir_commander.config import Config
from ir_commander.report import render_console
from ir_commander.triage import run_triage

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLE = os.path.join(HERE, "sample_incident")


def main() -> None:
    # Tighten the brute-force threshold and pin the year for reproducibility.
    config = Config(brute_force_threshold=5)
    report = run_triage([SAMPLE], config, assume_year=2026)

    render_console(report, timeline_rows=8)

    print("\n--- Machine-readable summary ---")
    print(f"verdict={report.verdict} score={report.score}")
    for finding in report.findings[:5]:
        techniques = ",".join(finding.mitre) or "-"
        print(
            f"  [{finding.severity.value:<8}] {finding.rule_id} "
            f"{finding.title} (ATT&CK {techniques})"
        )


if __name__ == "__main__":
    main()
