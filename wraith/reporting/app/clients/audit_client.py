import time
import httpx
from ..config import settings
from ..redaction import redact_report_value

class AuditClient:
    def __init__(self, base_url: str = settings.ACTIVE_EXPLOIT_RUNNER_URL):
        self.base_url = base_url
        self._cache: dict[str, tuple[float, list]] = {}
        self._cache_ttl = 30.0

    def clear_cache(self):
        self._cache.clear()

    async def get_audit_entries(self, investigation_id: str, target: str = None):
        now = time.monotonic()
        cached = self._cache.get(investigation_id)
        if cached and now - cached[0] < self._cache_ttl:
            entries = cached[1]
        else:
            try:
                async with httpx.AsyncClient(timeout=30.0) as client:
                    response = await client.get(f"{self.base_url}/audit/{investigation_id}")
                    response.raise_for_status()
                    entries = redact_report_value(response.json(), "audit_entries")
            except (httpx.ConnectError, httpx.ConnectTimeout, httpx.ReadTimeout, httpx.HTTPStatusError, httpx.HTTPError):
                entries = []
            self._cache[investigation_id] = (now, entries)
        if target:
            entries = [e for e in entries if e.get("target") == target]
        return entries

audit_client = AuditClient()