"""IR-Commander: offline forensic triage and incident timeline engine.

A pure-Python, fully offline digital-forensics-and-incident-response (DFIR)
toolkit. It parses common host and web artifacts (Linux auth logs, shell
history, web access logs, process and network snapshots, generic syslog),
normalizes them into a unified event timeline, applies a MITRE ATT&CK-tagged
detection rule engine, scores the incident, and renders console/JSON/CSV/SARIF/
HTML reports.

The package performs zero network calls and is safe for air-gapped use.
"""

from __future__ import annotations

__all__ = ["__version__"]

__version__ = "1.0.0"
