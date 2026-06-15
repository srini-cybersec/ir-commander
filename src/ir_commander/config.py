"""Configuration management for IR-Commander.

Configuration is resolved with a clear precedence:

1. Explicit CLI flags (highest priority).
2. Environment variables prefixed with ``IRC_``.
3. Built-in defaults (lowest priority).

The configuration object is deliberately immutable once constructed so that
parsers, the detection engine, and reporters all observe a consistent view.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field, replace

from .models import Severity

ENV_PREFIX = "IRC_"

#: Default rule identifiers excluded from runs (none by default).
DEFAULT_EXCLUDED: tuple[str, ...] = ()


def _env(name: str, default: str | None = None) -> str | None:
    """Read an ``IRC_``-prefixed environment variable."""
    return os.environ.get(f"{ENV_PREFIX}{name}", default)


def _env_bool(name: str, default: bool) -> bool:
    """Read a boolean environment variable (1/true/yes/on)."""
    raw = _env(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Config:
    """Resolved run configuration.

    Attributes:
        min_severity: Findings below this severity are dropped from reports.
        fail_on: Threshold severity that makes the CLI exit non-zero, or
            ``None`` to never fail on findings.
        excluded_rules: Rule identifiers to skip.
        brute_force_threshold: Failed-auth count from a single source that
            promotes activity to a brute-force finding.
        max_evidence: Maximum evidence events retained per finding.
        host: Optional host label override applied to parsed events.
        utc_offset_hours: Offset applied to timestamps lacking a timezone, to
            normalize syslog-style local times for the timeline.
    """

    min_severity: Severity = Severity.INFO
    fail_on: Severity | None = None
    excluded_rules: frozenset[str] = field(
        default_factory=lambda: frozenset(DEFAULT_EXCLUDED)
    )
    brute_force_threshold: int = 5
    max_evidence: int = 25
    host: str = ""
    utc_offset_hours: int = 0

    @classmethod
    def from_env(cls) -> Config:
        """Build a configuration from environment variables and defaults."""
        min_sev = _env("MIN_SEVERITY")
        fail_on = _env("FAIL_ON")
        excluded = _env("EXCLUDE_RULES")
        threshold = _env("BRUTE_FORCE_THRESHOLD")
        max_evidence = _env("MAX_EVIDENCE")
        offset = _env("UTC_OFFSET_HOURS")

        return cls(
            min_severity=(Severity.from_name(min_sev) if min_sev else Severity.INFO),
            fail_on=Severity.from_name(fail_on) if fail_on else None,
            excluded_rules=(
                frozenset(r.strip() for r in excluded.split(",") if r.strip())
                if excluded
                else frozenset(DEFAULT_EXCLUDED)
            ),
            brute_force_threshold=int(threshold) if threshold else 5,
            max_evidence=int(max_evidence) if max_evidence else 25,
            host=_env("HOST", "") or "",
            utc_offset_hours=int(offset) if offset else 0,
        )

    def with_overrides(self, **overrides: object) -> Config:
        """Return a copy with the given non-``None`` fields overridden."""
        clean = {k: v for k, v in overrides.items() if v is not None}
        return replace(self, **clean)  # type: ignore[arg-type]

    def is_rule_enabled(self, rule_id: str) -> bool:
        """Return ``True`` if ``rule_id`` is not excluded."""
        return rule_id not in self.excluded_rules
