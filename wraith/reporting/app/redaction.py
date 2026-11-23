import re
from typing import Any

_SENSITIVE_KEYS = {
    "authorization", "cookie", "set-cookie", "x-api-key", "x-csrf-token",
    "csrf", "csrf_token", "csrftoken", "xsrf", "x-xsrf-token", "token",
    "access_token", "refresh_token", "id_token", "session", "sessionid",
    "phpsessid", "password", "passwd", "secret", "api_key", "apikey",
    "private_key", "credential", "credentials", "auth", "proxy-authorization",
}
_SENSITIVE_VALUE_RE = re.compile(
    r"(?i)(bearer\s+[a-z0-9._\-]+|basic\s+[a-z0-9+/=]+|(?:api[_-]?key|token|secret|password|passwd|session|cookie|csrf)[\"'=:\s]+[^\s,;\"']+)"
)


def redact_report_value(value: Any, key_hint: str = "") -> Any:
    key = (key_hint or "").lower().replace("-", "_")
    if key in _SENSITIVE_KEYS or any(k in key for k in ("password", "secret", "token", "cookie", "csrf", "credential", "session", "auth")):
        if isinstance(value, (dict, list, tuple)):
            return redact_report_value(value, "")
        return "[REDACTED]" if value not in (None, "") else value
    if isinstance(value, dict):
        return {str(k): redact_report_value(v, str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_report_value(v, key_hint) for v in value]
    if isinstance(value, tuple):
        return tuple(redact_report_value(v, key_hint) for v in value)
    if isinstance(value, str):
        if len(value) > 8192:
            value = value[:8192] + "...[TRUNCATED]"
        redacted = _SENSITIVE_VALUE_RE.sub("[REDACTED]", value)
        redacted = re.sub(r"(?im)^(authorization|cookie|set-cookie|x-api-key|x-csrf-token|proxy-authorization):\s*.*$", r"\1: [REDACTED]", redacted)
        return redacted
    return value
