from __future__ import annotations

import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Dict, List, Optional
from urllib.parse import urljoin

from .schemas import ParameterResult


_TOKEN_RE = re.compile(r"(?:csrf|xsrf|nonce|token|authenticity)", re.I)
_ID_NAMES = frozenset({
    "id", "uid", "userid", "user_id", "orderid", "order_id",
    "account", "accountid", "account_id", "no", "num",
})
_SEARCH_NAMES = frozenset({"q", "query", "search", "term", "keyword", "filter", "s"})
_SKIP_TYPES = frozenset({"file", "image", "reset", "button", "password"})


@dataclass
class DiscoveredForm:
    url: str
    method: str
    parameters: List[ParameterResult] = field(default_factory=list)


def _example_value(name: str, value: str) -> str:
    if value:
        return value
    low = name.strip().lower()
    if low in _SEARCH_NAMES:
        return "a"
    if low in _ID_NAMES or low.endswith("_id") or low.endswith("id"):
        return "1"
    return "1"


def _parameter(name: str, value: str, input_type: str, location: str) -> Optional[ParameterResult]:
    name = (name or "").strip()
    if not name or name.lower() in {"login", "loginbutton"}:
        return None
    if _TOKEN_RE.search(name):
        return None
    normalized_type = (input_type or "text").strip().lower() or "text"
    if normalized_type in _SKIP_TYPES:
        return None
    return ParameterResult(
        name=name,
        location=location,
        param_type=normalized_type,
        example_value=_example_value(name, (value or "").strip()),
    )


class _FormParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: List[DiscoveredForm] = []
        self._form: Optional[DiscoveredForm] = None
        self._buffer_name: Optional[str] = None
        self._buffer_value: List[str] = []

    def _flush(self) -> None:
        if self._form is None or not self._buffer_name:
            return
        location = "query" if self._form.method == "GET" else "body"
        parameter = _parameter(self._buffer_name, "".join(self._buffer_value), "text", location)
        if parameter:
            self._form.parameters.append(parameter)
        self._buffer_name = None
        self._buffer_value = []

    def handle_starttag(self, tag: str, attrs: List[tuple]) -> None:
        tag = tag.lower()
        values: Dict[str, str] = {str(k).lower(): (v or "") for k, v in attrs}
        if tag == "form":
            self._flush()
            self._form = DiscoveredForm(
                url=(values.get("action") or "").strip(),
                method=(values.get("method") or "GET").strip().upper() or "GET",
            )
            self.forms.append(self._form)
            return
        if self._form is None:
            return
        if tag == "input":
            self._flush()
            location = "query" if self._form.method == "GET" else "body"
            parameter = _parameter(
                values.get("name"), values.get("value"),
                values.get("type"), location,
            )
            if parameter and "disabled" not in values:
                self._form.parameters.append(parameter)
            return
        if tag in {"textarea", "select"}:
            self._flush()
            self._buffer_name = (values.get("name") or "").strip() or None
            self._buffer_value = []

    def handle_data(self, data: str) -> None:
        if self._buffer_name:
            self._buffer_value.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in {"textarea", "select"}:
            self._flush()
        elif tag.lower() == "form":
            self._flush()
            self._form = None


def extract_forms(html: str, base_url: str) -> List[DiscoveredForm]:
    if not html:
        return []
    parser = _FormParser()
    try:
        parser.feed(html)
    except Exception:
        return []
    parser.close()
    out: List[DiscoveredForm] = []
    for form in parser.forms:
        url = urljoin(base_url, form.url or base_url).split("#", 1)[0]
        if not form.parameters:
            continue
        form.url = url
        out.append(form)
    return out
