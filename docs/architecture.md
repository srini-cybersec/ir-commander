# Architecture

IR-Commander is a single-pass, offline DFIR triage pipeline. Evidence flows
left-to-right; every stage is pure and side-effect free except for the final
report write.

```mermaid
flowchart LR
    A[Artifacts<br/>auth.log, history,<br/>access.log, ps, netstat] --> B[Parser Registry<br/>auto-detect / force]
    B --> C[Normalized Events]
    C --> D[Timeline Builder<br/>chronological merge]
    D --> E[Detection Engine<br/>23 ATT&CK rules]
    E --> F[Scorer<br/>capped 0-100 + verdict]
    F --> G{Reporters}
    G --> G1[Console rich]
    G --> G2[JSON]
    G --> G3[CSV]
    G --> G4[SARIF 2.1.0]
    G --> G5[HTML]
```

## Stages

1. **Parser registry** (`parsers/`) — each `ArtifactParser` implements `sniff()`
   for auto-detection and `parse_lines()` for extraction. Detection samples the
   first lines of a file and picks the highest-confidence parser; specific
   parsers outrank the generic syslog fallback on ties.
2. **Normalization** — every parser emits the shared `Event` model: an optional
   timezone-aware timestamp, a `source`, a free-text `message`, the original
   `raw` line, and a typed `fields` dict (`kind`, `src_ip`, `command` ...).
3. **Timeline** (`timeline.py`) — events are merged into one chronological
   ordering. Timestamp-less artifacts (process/network snapshots) sort last so
   they never distort the visible time window.
4. **Detection** (`detect/`) — the rule pack runs over the full event list.
   Rules are independent and isolated: a rule that raises is skipped, never
   aborting the run. Findings carry MITRE ATT&CK technique IDs, confidence,
   remediation, and the events that triggered them.
5. **Scoring** (`scoring.py`) — a bounded 0-100 score with per-severity caps and
   diminishing returns, mapped to a five-level verdict.
6. **Reporting** (`report/`) — console (Rich), JSON, CSV, SARIF 2.1.0, and a
   self-contained HTML dashboard.

## Design principles

- **Offline by construction.** No `requests`/`socket`/`urllib.request` imports.
  Safe for chain-of-custody handling of sensitive evidence and air-gapped labs.
- **Deterministic output.** Findings sort by severity then rule id; the only
  non-deterministic field is the generation timestamp.
- **Evidence-linked.** Every finding keeps the artifact path and line number of
  its triggering events, surfaced in SARIF locations for GitHub Code Scanning.
- **Extensible.** Add a parser by subclassing `ArtifactParser`; add a detection
  by subclassing `Rule` (or `PredicateRule`) and registering it in `ALL_RULES`.
