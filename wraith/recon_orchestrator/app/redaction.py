import re
from typing import Any

_PATTERNS = [
    re.compile(r"(?im)^(authorization|cookie|set-cookie|proxy-authorization|x-api-key|x-csrf-token):\s*.*$"),
    re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._\-+/=]+"),
    re.compile(r"(?i)\b(api[_-]?key|token|secret|password|passwd|session|csrf|authorization)\b([\"'=:\s]+)([^\s,;\"']+)"),
]


def redact_detail(value: Any, limit: int = 1000) -> str:
    text = str(value)
    for pat in _PATTERNS:
        text = pat.sub(
            lambda m: (m.group(1) + ": [REDACTED]")
            if m.lastindex == 1 and ":" in m.group(0)
            else (m.group(1) + " [REDACTED]" if m.group(0).lower().startswith("bearer") else m.group(1) + m.group(2) + "[REDACTED]"),
            text,
        )
    return text[:limit] + ("...[TRUNCATED]" if len(text) > limit else "")


def redact_text(value: Any, limit: int = 1000) -> str:
    return redact_detail(value, limit=limit)
