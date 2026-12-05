"""Resolve opaque scoped auth refs stored by active_exploit_runner.

Secrets are stored in Redis with short TTL under scoped_auth:<ref>. The sandbox
resolves them internally for gated tool execution; callers must never send raw
secrets when an auth_ref is available.
"""
from __future__ import annotations

import json
import os
from typing import Optional

from redis import Redis

REDIS_URL = os.getenv("REDIS_URL", "redis://redis:6379/0")
_PREFIX = "scoped_auth:"


def _client() -> Redis:
    return Redis.from_url(REDIS_URL, socket_timeout=3, socket_connect_timeout=3, decode_responses=True)


def resolve_scoped_auth(ref: str, *, investigation_id: Optional[str] = None, tool: Optional[str] = None) -> Optional[dict]:
    if not ref or not isinstance(ref, str):
        return None
    try:
        raw = _client().get(_PREFIX + ref)
    except Exception:
        return None
    if not raw:
        return None
    try:
        record = json.loads(raw)
    except Exception:
        return None
    if investigation_id and record.get("investigation_id") != investigation_id:
        return None
    if tool and record.get("tool") != tool:
        return None
    auth = record.get("auth")
    return auth if isinstance(auth, dict) else None
