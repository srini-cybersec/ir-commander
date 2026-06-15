# IR-Commander

> Offline forensic triage and incident timeline engine with MITRE ATT&CK-tagged detection.

[![CI](https://github.com/srini-cybersec/ir-commander/actions/workflows/ci.yml/badge.svg)](https://github.com/srini-cybersec/ir-commander/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Coverage](https://img.shields.io/badge/coverage-96%25-brightgreen.svg)](#testing--quality)
[![Offline](https://img.shields.io/badge/network-zero%20calls-success.svg)](#security-considerations)

IR-Commander is a **pure-Python, fully offline** DFIR toolkit. Point it at a
folder of triage artifacts pulled from a suspect host — auth logs, shell
history, web access logs, process and network snapshots — and it reconstructs a
unified incident timeline, runs a **23-rule MITRE ATT&CK-tagged detection
engine**, scores the incident 0-100, and produces console / JSON / CSV / SARIF /
HTML reports. It makes **zero network calls**, so it is safe for chain-of-custody
evidence handling and air-gapped labs.

---

## Problem statement

When a host is suspected of compromise, responders collect a grab-bag of log and
state artifacts and then face the slow, error-prone job of correlating them by
hand: *Was that SSH login the one that finally guessed the password? Did the
attacker establish persistence before or after they cleared history?* IR-Commander
automates the first-pass triage: it normalizes heterogeneous artifacts onto one
timeline, applies battle-tested detections mapped to ATT&CK, and hands the
responder a prioritized, evidence-linked finding list in seconds — entirely
offline.

## Features

- **Six artifact parsers, auto-detected** — Linux `auth.log`/`secure`, shell
  history (bash/zsh, timestamped or not), Apache/Nginx access logs, `ps aux`/
  `ps -ef`, `netstat`/`ss`, and a generic syslog fallback.
- **Super-timeline** — all events merged into one chronological view with a
  computed time window and per-source breakdown.
- **23 detection rules across 8 ATT&CK tactics** — brute force, valid-account
  abuse, account creation/persistence, reverse shells, download-and-execute,
  log tampering, credential dumping, defense evasion, web attacks (SQLi, LFI,
  web shells, command injection), scanner UAs, and suspicious process/network
  state. Each finding carries technique IDs, confidence, remediation, and the
  triggering evidence.
- **Bounded 0-100 risk score** with per-severity caps and a five-level verdict
  (`CRITICAL` / `HIGH_RISK` / `MODERATE` / `LOW_RISK` / `CLEAN`).
- **Five report formats** — Rich console, JSON, CSV, **SARIF 2.1.0** (GitHub
  Code Scanning), and a self-contained HTML dashboard.
- **CI-friendly** — `--fail-on`, `--min-severity`, `--exclude-rule`, env-var
  config, and a hardened non-root Docker image.

## Architecture

```
 Artifacts                Parser registry        Normalized        Detection
 (auth.log, history,  ->  (auto-detect /     ->   timeline    ->   engine      ->  Score + verdict
  access.log, ps,          force parser)          (Event[])        (23 rules)       (0-100)
  netstat)                                                                              |
                                                                                        v
                                       console / JSON / CSV / SARIF 2.1.0 / HTML reports
```

See [docs/architecture.md](docs/architecture.md) for the full pipeline and a
Mermaid diagram.

## Installation

```bash
# From source (recommended for now)
git clone https://github.com/srini-cybersec/ir-commander.git
cd ir-commander
python -m venv .venv && source .venv/bin/activate
pip install -e .

# Or bootstrap dev environment + tests in one shot
./scripts/setup.sh
```

Requires Python 3.11+. Runtime dependencies: `click`, `rich`, `jinja2`, `pyyaml`.

## Usage

```bash
# Triage a directory of collected artifacts (rich console report)
ir-commander triage ./evidence/ --assume-year 2026

# Machine-readable output for pipelines
ir-commander triage ./evidence/ -f json -o incident.json
ir-commander triage ./evidence/ -f sarif -o incident.sarif
ir-commander triage ./evidence/ -f html  -o incident.html

# Gate a pipeline: exit code 2 if any HIGH_RISK+ verdict is reached
ir-commander triage ./evidence/ --fail-on HIGH

# Build just the chronological super-timeline
ir-commander timeline ./evidence/ --limit 50

# Inspect the rule pack
ir-commander rules
```

Try it immediately against the bundled sample incident:

```bash
ir-commander triage examples/sample_incident/ --assume-year 2026 --timeline 8
python examples/demo.py     # programmatic API demo
```

### Example output (sample incident)

```
╭──────────────── IR-COMMANDER • Incident Triage Report ────────────────╮
│ Verdict:  CRITICAL     Risk Score: 100/100                            │
╰───────────────────────────────────────────────────────────────────────╯
 Artifacts parsed    5
 Events on timeline  27
 Findings            18
 Severity            CRITICAL: 3  HIGH: 11  MEDIUM: 3  LOW: 1

 CRITICAL  IRC-AUTH-002  Successful SSH login after brute force   T1110, T1078
 CRITICAL  IRC-AUTH-003  Privileged (UID 0) account created       T1136, T1078
 CRITICAL  IRC-CMD-001   Reverse shell execution                  T1059
 HIGH      IRC-CMD-005   Persistence mechanism establishment      T1053, T1098, T1543
 ...
```

## CLI reference

| Command | Purpose |
| --- | --- |
| `triage PATHS...` | Parse, detect, score, and report on artifacts/directories |
| `timeline PATHS...` | Print the chronological super-timeline |
| `rules` | List the built-in detection rules (console or `-f json`) |
| `version` | Print the tool version |

Key `triage` options: `-f/--format`, `-o/--output`, `--min-severity`,
`--fail-on`, `--exclude-rule` (repeatable), `--force-parser`, `--assume-year`,
`--utc-offset`, `--host`, `--brute-threshold`, `--timeline N`.

### Configuration

All options can be set via `IRC_`-prefixed environment variables, e.g.:

```bash
export IRC_MIN_SEVERITY=MEDIUM
export IRC_FAIL_ON=HIGH
export IRC_BRUTE_FORCE_THRESHOLD=8
export IRC_EXCLUDE_RULES="IRC-WEB-005,IRC-CMD-008"
```

Precedence: **CLI flags > environment variables > defaults.**

## Detection rules

| `IRC-AUTH-001` | SSH brute-force attempts | HIGH | T1110 |
| `IRC-AUTH-002` | Successful SSH login after brute force | CRITICAL | T1110, T1078 |
| `IRC-AUTH-003` | Privileged (UID 0) account created | CRITICAL | T1136, T1078 |
| `IRC-AUTH-004` | New account or group created | MEDIUM | T1136 |
| `IRC-AUTH-005` | Root password changed | HIGH | T1098 |
| `IRC-AUTH-006` | Repeated sudo authentication failures | MEDIUM | T1548 |
| `IRC-CMD-001` | Reverse shell execution | CRITICAL | T1059 |
| `IRC-CMD-002` | Download-and-execute (curl/wget pipe to shell) | HIGH | T1059, T1105 |
| `IRC-CMD-003` | Log or shell-history tampering | HIGH | T1070 |
| `IRC-CMD-004` | Credential access / dumping | HIGH | T1003, T1552 |
| `IRC-CMD-005` | Persistence mechanism establishment | HIGH | T1053, T1098, T1543 |
| `IRC-CMD-006` | Defense impairment | MEDIUM | T1562 |
| `IRC-CMD-007` | Obfuscated (base64) command execution | MEDIUM | T1027, T1059 |
| `IRC-CMD-008` | Host reconnaissance / discovery cluster | LOW | T1082, T1033 |
| `IRC-WEB-001` | SQL injection attempt | HIGH | T1190 |
| `IRC-WEB-002` | Path traversal / LFI attempt | HIGH | T1190 |
| `IRC-WEB-003` | Web shell access | HIGH | T1505.003 |
| `IRC-WEB-004` | Command injection attempt | HIGH | T1190 |
| `IRC-WEB-005` | Security scanner user-agent | MEDIUM | T1595 |
| `IRC-WEB-006` | Forced browsing / enumeration | MEDIUM | T1595 |
| `IRC-PROC-001` | Suspicious running process | HIGH | T1059 |
| `IRC-PROC-002` | Process executing from temporary directory | MEDIUM | T1036 |
| `IRC-NET-001` | Listener on suspicious port | MEDIUM | T1571 |

## Docker

```bash
docker build -t ir-commander .
docker run --rm --network=none -v "$PWD/evidence:/data:ro" \
    ir-commander triage /data --assume-year 2026 -f sarif

# Or with docker-compose (read-only, no network, cap_drop ALL, non-root)
docker compose run --rm ir-commander triage /data -f json
```

The image runs as non-root UID 10001 with a read-only filesystem and no
network access.

## Testing & quality

```bash
pip install -e ".[dev]"
pytest tests/ -v --cov=ir_commander --cov-report=term-missing
black --check src/ tests/ --line-length 88
ruff check src/ tests/
mypy src/ --ignore-missing-imports --no-strict-optional
bandit -r src/ -ll
```

- **82 tests, 96% coverage**
- Black-formatted, Ruff-clean, Mypy-clean, zero Bandit findings at `-ll`

## Security considerations

- **Zero network calls.** The package imports no networking module; evidence
  never leaves the host. Verify with `grep -rE 'requests|socket|urllib.request' src/`.
- **Defensive parsers.** Parsers are bounded and never `eval`/execute artifact
  content; a malformed or adversarial line is skipped, not trusted.
- **No secrets at rest.** No credentials or API keys are read or stored; the
  test fixtures use only RFC 5737 documentation IP ranges.
- **Static, advisory results.** IR-Commander performs first-pass triage. Always
  validate findings against primary evidence before drawing conclusions or
  taking containment action.
- **Authorized use only.** Use solely on systems and data you are authorized to
  investigate.

## Contributing

Contributions are welcome.

1. Fork and create a feature branch.
2. Add a parser (`ArtifactParser`) or rule (`Rule`/`PredicateRule`) with tests.
3. Ensure `black`, `ruff`, `mypy`, `bandit`, and `pytest` all pass.
4. Open a pull request describing the artifact/technique and including a sample.

## License

[MIT](LICENSE) © 2026 srini-cybersec
