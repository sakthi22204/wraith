"""Out-of-band callback client.

A blind SSRF/XXE/RCE/SSTI has no in-band response to grade: the only evidence
is that the target made a request we can observe. This module owns the two
halves of that observation:

* a token-bound callback URL (local listener, or an interactsh correlation),
* the interactsh registration/poll cycle that collects interactions.

It is deliberately transport-level. Payload placement and grading stay in the
injection harness / validation service, so the rule that a finding is never
confirmed without an observed callback lives in one place.
"""
import asyncio
import base64
import json
import secrets
import time
import uuid
from typing import Any, Dict, List, Optional

import httpx

from .redaction import redact_text

try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
except Exception:  # pragma: no cover - optional in slim test envs
    hashes = serialization = asym_padding = rsa = Cipher = algorithms = modes = None

# Opaque markers survive form encoding, so a generator can place one in a query
# string before the callback URL exists and have it substituted at send time.
TOKEN_PARAM = "WRAITH_OOB_TOKEN"
HTTP_PARAM = "WRAITH_OOB_CALLBACK"
DNS_PARAM = "WRAITH_OOB_DNS"
BRACED_TOKEN = "{{OOB_TOKEN}}"
BRACED_HTTP = "{{OOB_URL}}"
BRACED_DNS = "{{OOB_DNS}}"
MAX_CALLBACK_BYTES = 65536

_sessions: Dict[str, dict] = {}
_lock = asyncio.Lock()


def _now() -> float:
    return time.time()


def crypto_available() -> bool:
    return all(x is not None for x in (rsa, serialization, asym_padding, hashes, Cipher, algorithms, modes))


def normalize_correlation_id(value: str) -> str:
    import re
    return re.sub(r"[^a-z0-9]", "", str(value or "").lower())


def callback_urls(token: str, *, interactsh: Optional[dict] = None,
                  domain: str = "", host: Optional[str] = None,
                  port: Optional[int] = None,
                  dns_port: Optional[int] = None) -> Dict[str, str]:
    """Return the http + dns callback hints for a token.

    An interactsh correlation is only useful as a public callback when its
    domain is known. Without one the local listener is the only address that is
    certain to route, so it is the safe default.
    """
    try:
        from ..config import settings
    except Exception:
        from mcp_servers.config import settings

    domain = (domain or getattr(settings, "INTERACTSH_DOMAIN", "") or "").strip()
    correlation = str((interactsh or {}).get("correlation_id") or "").strip()
    if correlation and domain:
        # interactsh routes on <correlation>.<domain>; the token is carried in
        # the HTTP path (and matched against the session's interaction list for
        # DNS) so every callback still proves the same token.
        hostname = f"{correlation}.{domain}"
        return {"http": f"http://{hostname}/{token}", "dns": hostname,
                "source": "interactsh"}
    host = host or getattr(settings, "OOB_CALLBACK_HOST", "127.0.0.1")
    port = int(port or getattr(settings, "OOB_CALLBACK_PORT", 8091) or 8091)
    dns_port = int(dns_port or getattr(settings, "OOB_DNS_PORT", 5353) or 5353)
    return {
        "http": f"http://{host}:{port}/oob/{token}",
        "dns": f"udp://{host}:{dns_port}/{token}.oob.invalid",
        "source": "local",
    }


def render(value: Any, mapping: Dict[str, str]) -> Any:
    """Replace callback placeholders in a URL/body/headers structure."""
    if isinstance(value, str):
        out = value
        for needle, replacement in mapping.items():
            out = out.replace(needle, replacement)
        return out
    if isinstance(value, dict):
        return {render(k, mapping): render(v, mapping) for k, v in value.items()}
    if isinstance(value, list):
        return [render(v, mapping) for v in value]
    return value


def new_session(server_url: str, auth_token: str = "") -> dict:
    base = (server_url or "").rstrip("/")
    if not base:
        return {}
    if not crypto_available():
        return {"error": "interactsh crypto unavailable: cryptography package required"}
    try:
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pub = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        pub_b64 = base64.b64encode(pub).decode("ascii")
        correlation_id = normalize_correlation_id(uuid.uuid4().hex[:20])
        return {
            "server_url": base,
            "correlation_id": correlation_id,
            "secret": secrets.token_urlsafe(24),
            "private_key": private_key,
            "public_key_b64": pub_b64,
            "token": auth_token or "",
            "expires": _now() + 3600,
        }
    except Exception as exc:  # noqa: BLE001
        return {"error": redact_text(f"interactsh keygen error: {type(exc).__name__}: {exc}")}


async def register(session: dict) -> dict:
    base = str(session.get("server_url") or "").rstrip("/")
    if not base:
        return {"error": "interactsh server URL missing"}
    headers = {"Content-Type": "application/json"}
    if session.get("token"):
        headers["Authorization"] = str(session["token"])
    payload = {
        "public-key": session.get("public_key_b64", ""),
        "secret-key": session.get("secret", ""),
        "correlation-id": session.get("correlation_id", ""),
    }
    try:
        async with httpx.AsyncClient(timeout=10.0, verify=True) as client:
            resp = await client.post(f"{base}/register", json=payload, headers=headers)
            if resp.status_code >= 400:
                return {"error": f"interactsh register failed: {resp.status_code}"}
            data = resp.json() if resp.content else {}
    except Exception as exc:  # noqa: BLE001
        return {"error": redact_text(f"interactsh register error: {type(exc).__name__}: {exc}")}
    session["correlation_id"] = normalize_correlation_id(
        data.get("correlation-id") or data.get("correlation_id") or session.get("correlation_id")
    )
    if data.get("secret-key") or data.get("secret_key"):
        session["secret"] = str(data.get("secret-key") or data.get("secret_key"))
    session["registered"] = True
    session["expires"] = _now() + 3600
    return session


async def session(server_url: str, auth_token: str = "") -> dict:
    base = (server_url or "").rstrip("/")
    if not base:
        return {}
    async with _lock:
        cached = _sessions.get(base)
        if cached and cached.get("expires", 0) > _now() and cached.get("registered"):
            return cached
        created = new_session(base, auth_token)
        if created.get("error"):
            return created
        registered = await register(created)
        if registered.get("error"):
            return registered
        _sessions[base] = registered
        return registered


def _b64d_loose(value: str) -> bytes:
    raw = str(value or "").strip()
    raw += "=" * ((4 - len(raw) % 4) % 4)
    try:
        return base64.b64decode(raw, validate=False)
    except Exception:  # noqa: BLE001
        try:
            return base64.urlsafe_b64decode(raw)
        except Exception:  # noqa: BLE001
            return b""


def _redact_structure(value, limit: int = 8192):
    if isinstance(value, dict):
        return {str(k): _redact_structure(v, limit) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact_structure(v, limit) for v in value]
    if isinstance(value, bytes):
        value = value.decode(errors="replace")
    if isinstance(value, str):
        return redact_text(value[:limit])
    return value


def decrypt_item(item: Any, private_key) -> Optional[dict]:
    if not isinstance(item, dict):
        if isinstance(item, str):
            return {"type": "interactsh", "raw": redact_text(item[:2048])}
        return None
    if not item.get("aes_key") and not item.get("data"):
        redacted = _redact_structure(item)
        redacted["type"] = redacted.get("protocol") or redacted.get("type") or "interactsh"
        return redacted
    if private_key is None or not crypto_available():
        return {"type": "interactsh", "error": "encrypted interaction cannot be decrypted (missing key/crypto)"}
    try:
        enc_key_blob = _b64d_loose(item.get("aes_key", ""))
        try:
            aes_key = private_key.decrypt(
                enc_key_blob,
                asym_padding.OAEP(
                    mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(), label=None,
                ),
            )
        except Exception:  # noqa: BLE001
            aes_key = private_key.decrypt(enc_key_blob, asym_padding.PKCS1v15())
        blob = _b64d_loose(item.get("data", ""))
        if len(blob) < 16:
            raise ValueError("ciphertext too short")
        iv, ct = blob[:16], blob[16:]
        decryptor = Cipher(algorithms.AES(aes_key), modes.CFB(iv)).decryptor()
        plain = decryptor.update(ct) + decryptor.finalize()
        decoded = plain.decode("utf-8", errors="replace")
        try:
            obj = json.loads(decoded)
            if isinstance(obj, dict):
                obj = _redact_structure(obj)
                obj["type"] = obj.get("protocol") or obj.get("type") or "interactsh"
                return obj
        except Exception:  # noqa: BLE001
            pass
        return {"type": "interactsh", "raw": redact_text(decoded[:4096])}
    except Exception as exc:  # noqa: BLE001
        return {"type": "interactsh", "error": redact_text(f"decrypt failed: {type(exc).__name__}")}


async def deregister(session: dict) -> None:
    base = str((session or {}).get("server_url") or "").rstrip("/")
    corr = str((session or {}).get("correlation_id") or "")
    secret = str((session or {}).get("secret") or "")
    if not base or not corr or not secret:
        return
    headers = {}
    if session.get("token"):
        headers["Authorization"] = str(session["token"])
    try:
        async with httpx.AsyncClient(timeout=5.0, verify=True) as client:
            await client.post(
                f"{base}/deregister",
                json={"correlation-id": corr, "secret-key": secret},
                headers=headers,
            )
    except Exception:  # noqa: BLE001
        return


async def poll(server_url: str, correlation_id: str, secret: str,
               auth_token: str = "", private_key=None) -> List[dict]:
    base = (server_url or "").rstrip("/")
    if not base or not correlation_id or not secret:
        return []
    headers = {}
    if auth_token:
        headers["Authorization"] = auth_token
    try:
        async with httpx.AsyncClient(timeout=10.0, verify=True) as client:
            resp = await client.get(
                f"{base}/poll",
                params={"id": correlation_id, "secret": secret},
                headers=headers,
            )
            if resp.status_code >= 400:
                return []
            data = resp.json() if resp.content else {}
    except Exception:  # noqa: BLE001
        return []
    items = data.get("data") or data.get("interactions") or []
    out = []
    for item in items:
        dec = decrypt_item(item, private_key)
        if dec:
            out.append(dec)
    return out


async def perform_request(url: str, *, method: str = "GET", headers=None,
                          body=None, timeout: float = 10.0) -> Dict[str, Any]:
    """Send the payload-bearing request and report reachability, not content.

    The response body is deliberately not returned: the only evidence this
    class needs is that the target fetched the callback. Keeping the body out of
    the record also keeps unrelated page secrets out of the finding.
    """
    target = str(url or "").strip()
    from urllib.parse import urlparse
    parsed = urlparse(target)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        return {"reached_target": False, "status_code": 0,
                "error": "invalid OOB target URL"}
    limit = max(0.5, min(float(timeout or 10.0), 20.0))
    payload = body
    if isinstance(payload, (dict, list)):
        payload = json.dumps(payload)
    try:
        async with httpx.AsyncClient(
            timeout=limit, follow_redirects=False,
            limits=httpx.Limits(max_connections=2, max_keepalive_connections=0),
        ) as client:
            resp = await client.request(
                (method or "GET").upper(), target,
                headers={str(k): str(v) for k, v in (headers or {}).items()} or None,
                content=payload if payload is not None else None,
            )
        return {
            "reached_target": True,
            "status_code": resp.status_code,
            "error": None,
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "reached_target": False,
            "status_code": 0,
            "error": redact_text(f"{type(exc).__name__}: {exc}"),
        }


def summarize(token: str, interactions: List[dict], callback: Dict[str, str],
              request: Optional[dict] = None) -> Dict[str, Any]:
    """The structured OOB result the runner grades.

    ``performed`` says the harness ran; ``interacted`` says a callback actually
    arrived. They are separate so an absent callback is INCONCLUSIVE rather
    than a refutation.
    """
    first = interactions[0] if interactions else {}
    remote = str(first.get("remote-address") or first.get("remote_addr")
                 or first.get("source") or "")
    protocol = str(first.get("protocol") or first.get("type") or "")
    return {
        "performed": bool((request or {}).get("performed", False)),
        "interacted": bool(interactions),
        "protocol": protocol,
        "remote_addr": remote,
        "raw": redact_text(json.dumps(first, default=str)[:MAX_CALLBACK_BYTES]) if first else "",
        "token": token,
        "interactions": interactions,
        "callback_url": callback.get("http", ""),
        "dns_callback": callback.get("dns", ""),
        "callback_source": callback.get("source", ""),
        "request": request or {},
        "status": "ok",
    }
