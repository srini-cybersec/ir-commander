"""Report renderers for every supported output format."""

from __future__ import annotations

from collections.abc import Callable

from ..models import IncidentReport
from .console import render_console
from .csv_report import render_csv
from .html_report import render_html
from .json_report import render_json
from .sarif import render_sarif

__all__ = [
    "render_console",
    "render_csv",
    "render_html",
    "render_json",
    "render_sarif",
    "render",
]

#: Non-console formats keyed by CLI name.
_TEXT_RENDERERS: dict[str, Callable[[IncidentReport], str]] = {
    "json": render_json,
    "csv": render_csv,
    "sarif": render_sarif,
    "html": render_html,
}


def render(report: IncidentReport, fmt: str) -> str:
    """Render ``report`` to a string for any non-console ``fmt``."""
    try:
        return _TEXT_RENDERERS[fmt](report)
    except KeyError as exc:
        raise ValueError(f"unsupported format: {fmt!r}") from exc
