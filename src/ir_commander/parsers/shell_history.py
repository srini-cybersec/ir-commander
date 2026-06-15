"""Parser for shell history files (``.bash_history``, ``.zsh_history``).

Supports both unstamped histories and the timestamped variant where bash
writes a ``#<epoch>`` line before each command (``HISTTIMEFORMAT`` set), as
well as the zsh extended-history ``: <epoch>:<dur>;<cmd>`` format.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from ..models import Event
from .base import ArtifactParser, make_event
from .timeutil import parse_epoch

_ZSH_RE = re.compile(r"^:\s*(?P<epoch>\d{10,13}):\d+;(?P<cmd>.*)$")
_BASH_TS_RE = re.compile(r"^#(?P<epoch>\d{10,13})\s*$")


class ShellHistoryParser(ArtifactParser):
    """Parse bash/zsh shell history into command events."""

    name = "shell_history"
    description = "Shell history (bash/zsh), with optional epoch timestamps"

    def sniff(self, sample: list[str]) -> float:
        if not sample:
            return 0.0
        cmd_tokens = ("cd ", "ls", "sudo ", "cat ", "wget ", "curl ", "chmod ")
        zsh = sum(1 for line in sample if _ZSH_RE.match(line))
        bash_ts = sum(1 for line in sample if _BASH_TS_RE.match(line))
        cmds = sum(
            1 for line in sample if any(line.startswith(t.strip()) for t in cmd_tokens)
        )
        if zsh:
            return min(1.0, 0.5 + zsh / len(sample))
        if bash_ts:
            return min(1.0, 0.5 + bash_ts / len(sample))
        # Plain history is ambiguous: claim a weak match only.
        return 0.35 if cmds else 0.1

    def parse_lines(
        self, lines: Iterator[tuple[int, str]], path: str
    ) -> Iterator[Event]:
        pending_ts = None
        for line_no, text in lines:
            zsh = _ZSH_RE.match(text)
            if zsh:
                ts = parse_epoch(zsh.group("epoch"))
                yield self._cmd_event(ts, zsh.group("cmd").strip(), text, path, line_no)
                continue
            bash_ts = _BASH_TS_RE.match(text)
            if bash_ts:
                pending_ts = parse_epoch(bash_ts.group("epoch"))
                continue
            yield self._cmd_event(pending_ts, text.strip(), text, path, line_no)
            pending_ts = None

    def _cmd_event(
        self,
        ts: object,
        command: str,
        raw: str,
        path: str,
        line_no: int,
    ) -> Event:
        return make_event(
            ts,  # type: ignore[arg-type]
            self.name,
            f"shell command: {command}",
            raw,
            host=self.host_label(""),
            fields={"kind": "shell_command", "command": command},
            path=path,
            line_no=line_no,
        )
