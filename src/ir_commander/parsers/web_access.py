"""Parser for web server access logs (Apache/Nginx Common & Combined format).

    127.0.0.1 - - [10/Oct/2000:13:55:36 -0700] "GET /a HTTP/1.0" 200 2326 "ref" "ua"
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from urllib.parse import unquote

from ..models import Event
from .base import ArtifactParser, make_event
from .timeutil import parse_clf_ts

_CLF_RE = re.compile(
    r"^(?P<ip>[0-9a-fA-F:.]+)\s+\S+\s+(?P<user>\S+)\s+"
    r"\[(?P<time>[^\]]+)\]\s+"
    r'"(?P<method>[A-Z]+)\s+(?P<url>[^"]*?)\s+(?P<proto>HTTP/[0-9.]+)"\s+'
    r"(?P<status>\d{3})\s+(?P<size>\d+|-)"
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)


class WebAccessParser(ArtifactParser):
    """Parse Apache/Nginx access logs into HTTP request events."""

    name = "web_access"
    description = "Web server access log (Apache/Nginx common & combined)"

    def sniff(self, sample: list[str]) -> float:
        hits = sum(1 for line in sample if _CLF_RE.match(line))
        if not sample:
            return 0.0
        return min(1.0, hits / max(1, len(sample)))

    def parse_lines(
        self, lines: Iterator[tuple[int, str]], path: str
    ) -> Iterator[Event]:
        for line_no, text in lines:
            m = _CLF_RE.match(text)
            if not m:
                continue
            ts = parse_clf_ts(m.group("time"))
            url = m.group("url")
            yield make_event(
                ts,
                self.name,
                f'{m.group("method")} {url} -> {m.group("status")} '
                f'from {m.group("ip")}',
                text,
                host=self.host_label(""),
                fields={
                    "kind": "http_request",
                    "src_ip": m.group("ip"),
                    "method": m.group("method"),
                    "url": url,
                    "url_decoded": unquote(url),
                    "status": int(m.group("status")),
                    "user_agent": m.group("ua") or "",
                    "referer": m.group("referer") or "",
                },
                path=path,
                line_no=line_no,
            )
