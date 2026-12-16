"""Safe liveness grading for leaked secrets.

Runs after trufflehog/secretfinder hits. A detector hit is not proof a
credential still works. This module performs a minimal, provider-specific live
check and returns a redacted verdict:

- CONFIRMED   -> provider accepted/verified the credential (live/weak)
- INCONCLUSIVE -> could not confirm liveness (unsupported, missing material,
                  network/rate-limit/error)

It never returns REFUTED for a secret that may only be blocked by policy/network,
and it never includes the raw secret in returned evidence.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import threading
import time
from typing import Any, Dict, Optional
from urllib.parse import urlparse

import httpx

_DEFAULT_LIMIT = 5
_DEFAULT_WINDOW = 60.0
_AWS_LIMIT = 2
_AWS_WINDOW = 60.0
_API_PING_LIMIT = 3
_API_PING_WINDOW = 60.0

_JWT_RE = re.compile(r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")
_AWS_ACCESS_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_AWS_SECRET_RE = re.compile(r"(?<![A-Za-z0-9/+=])[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])")
_WEAK_JWT_SECRETS = ("", "secret", "password", "admin", "changeme", "123456", "jwtsecret", "default", "test", "key")


class _RateLimiter:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._events: Dict[str, list[float]] = {}

    def allow(self, service: str, limit: int = _DEFAULT_LIMIT, window: float = _DEFAULT_WINDOW) -> bool:
        now = time.monotonic()
        with self._lock:
            bucket = [t for t in self._events.get(service, []) if now - t < window]
            if len(bucket) >= limit:
                self._events[service] = bucket
                return False
            bucket.append(now)
            self._events[service] = bucket
            return True


_rate_limiter = _RateLimiter()


def reset_rate_limits() -> None:
    _rate_limiter._events.clear()


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64url_decode(seg: str) -> bytes:
    pad = "=" * (-len(seg) % 4)
    return base64.urlsafe_b64decode(seg + pad)


def redact_secret(secret: str) -> str:
    if not secret:
        return ""
    s = str(secret)
    if len(s) <= 8:
        return "[REDACTED]"
    return f"{s[:4]}...{s[-4:]}(redacted)"


def _result(status: str, provider: str, reason: str, *, secret: str = "", check: str = "",
            evidence: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "status": status,
        "provider": provider,
        "check": check,
        "reason": reason,
        "secret": redact_secret(secret),
        "live": status == "CONFIRMED",
    }
    if evidence:
        out["evidence"] = evidence
    return out


def _inconclusive(provider: str, reason: str, *, secret: str = "", check: str = "") -> Dict[str, Any]:
    return _result("INCONCLUSIVE", provider, reason, secret=secret, check=check)


def _confirmed(provider: str, reason: str, *, secret: str = "", check: str = "",
               evidence: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    return _result("CONFIRMED", provider, reason, secret=secret, check=check, evidence=evidence)


def _aws_sign(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _aws_sig_v4_headers(access_key: str, secret_key: str, session_token: str = "", *,
                        region: str = "us-east-1", service: str = "sts",
                        host: str = "sts.amazonaws.com") -> Dict[str, str]:
    method = "POST"
    uri = "/"
    query = ""
    body = "Action=GetCallerIdentity&Version=2011-05-15"
    amz_date = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    date_stamp = time.strftime("%Y%m%d", time.gmtime())
    payload_hash = hashlib.sha256(body.encode("utf-8")).hexdigest()
    headers = {
        "content-type": "application/x-www-form-urlencoded; charset=utf-8",
        "host": host,
        "x-amz-date": amz_date,
    }
    if session_token:
        headers["x-amz-security-token"] = session_token
    signed_keys = sorted(headers)
    canonical_headers = "".join(f"{k}:{headers[k]}\n" for k in signed_keys)
    signed_headers = ";".join(signed_keys)
    canonical_request = "\n".join([method, uri, query, canonical_headers, signed_headers, payload_hash])
    algorithm = "AWS4-HMAC-SHA256"
    scope = f"{date_stamp}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join([algorithm, amz_date, scope, hashlib.sha256(canonical_request.encode("utf-8")).hexdigest()])
    k_date = _aws_sign(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = hmac.new(k_date, region.encode("utf-8"), hashlib.sha256).digest()
    k_service = hmac.new(k_region, service.encode("utf-8"), hashlib.sha256).digest()
    k_signing = hmac.new(k_service, b"aws4_request", hashlib.sha256).digest()
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    out = {
        "Content-Type": headers["content-type"],
        "Host": host,
        "X-Amz-Date": amz_date,
        "Authorization": f"{algorithm} Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
    }
    if session_token:
        out["X-Amz-Security-Token"] = session_token
    return out


def grade_aws_sts(access_key: str, secret_key: str, session_token: str = "", *,
                  timeout: float = 5.0, transport=None) -> Dict[str, Any]:
    provider = "aws_sts"
    if not access_key or not secret_key:
        return _inconclusive(provider, "missing access key or secret key", secret=access_key, check="GetCallerIdentity")
    if not _rate_limiter.allow("aws_sts", _AWS_LIMIT, _AWS_WINDOW):
        return _inconclusive(provider, "per-service rate limit reached; not validated", secret=access_key, check="GetCallerIdentity")
    body = "Action=GetCallerIdentity&Version=2011-05-15"
    try:
        headers = _aws_sig_v4_headers(access_key, secret_key, session_token)
        client = httpx.Client(timeout=timeout, transport=transport)
        try:
            resp = client.post("https://sts.amazonaws.com/", content=body, headers=headers)
        finally:
            client.close()
    except Exception as e:
        return _inconclusive(provider, f"sts request failed: {type(e).__name__}", secret=access_key, check="GetCallerIdentity")
    text = resp.text or ""
    if resp.status_code == 200 and "<GetCallerIdentityResult>" in text and "<Arn>" in text:
        arn = re.search(r"<Arn>([^<]+)</Arn>", text)
        account = re.search(r"<Account>([^<]+)</Account>", text)
        evidence: Dict[str, Any] = {}
        if account:
            evidence["account"] = account.group(1)[:64]
        if arn:
            evidence["arn"] = arn.group(1)[:200]
        return _confirmed(provider, "STS GetCallerIdentity accepted the credential", secret=access_key,
                          check="GetCallerIdentity", evidence=evidence or None)
    if resp.status_code in (400, 403):
        return _inconclusive(provider, f"sts rejected credential (status {resp.status_code})", secret=access_key, check="GetCallerIdentity")
    return _inconclusive(provider, f"unexpected sts response (status {resp.status_code})", secret=access_key, check="GetCallerIdentity")


def _jwt_parts(token: str):
    try:
        h_b, p_b, s_b = token.split(".")
        header = json.loads(_b64url_decode(h_b))
        payload = json.loads(_b64url_decode(p_b))
        if not isinstance(header, dict) or not isinstance(payload, dict):
            return None
        return h_b, p_b, s_b, header, payload
    except Exception:
        return None


def grade_jwt_weak_secret(token: str) -> Dict[str, Any]:
    provider = "jwt"
    parts = _jwt_parts(token)
    if not parts:
        return _inconclusive(provider, "not a parseable JWT", secret=token, check="weak-secret")
    h_b, p_b, s_b, header, _payload = parts
    alg = str(header.get("alg") or "").upper()
    if alg in {"NONE", ""}:
        return _inconclusive(provider, "jwt uses alg=none (no secret to validate)", secret=token, check="weak-secret")
    if alg not in {"HS256", "HS384", "HS512"}:
        return _inconclusive(provider, f"jwt alg {alg} not validated by local weak-secret test", secret=token, check="weak-secret")
    if not _rate_limiter.allow("jwt_weak_secret", _DEFAULT_LIMIT, _DEFAULT_WINDOW):
        return _inconclusive(provider, "per-service rate limit reached; not validated", secret=token, check="weak-secret")
    digest = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}[alg]
    signing_input = f"{h_b}.{p_b}".encode()
    for weak in _WEAK_JWT_SECRETS:
        expected = _b64url(hmac.new(weak.encode("utf-8"), signing_input, digest).digest())
        if hmac.compare_digest(expected, s_b):
            return _confirmed(provider, f"jwt signature verified with weak secret ({alg})", secret=token,
                              check="weak-secret", evidence={"alg": alg, "weak_secret": True})
    return _inconclusive(provider, f"jwt not verified with bounded weak-secret list ({alg})", secret=token, check="weak-secret")


def grade_api_key_ping(url: str, secret: str, *, header_name: str = "Authorization",
                       timeout: float = 5.0, transport=None) -> Dict[str, Any]:
    provider = "api_key"
    if not url or not secret:
        return _inconclusive(provider, "missing url or secret", secret=secret, check="api-key-ping")
    parsed = urlparse(url)
    if parsed.scheme not in {"https", "http"} or not parsed.netloc:
        return _inconclusive(provider, "invalid ping url", secret=secret, check="api-key-ping")
    if not _rate_limiter.allow(f"api_ping:{parsed.netloc.lower()}", _API_PING_LIMIT, _API_PING_WINDOW):
        return _inconclusive(provider, "per-service rate limit reached; not validated", secret=secret, check="api-key-ping")
    try:
        client = httpx.Client(timeout=timeout, transport=transport, follow_redirects=False)
        try:
            resp = client.get(url, headers={header_name: secret})
        finally:
            client.close()
    except Exception as e:
        return _inconclusive(provider, f"ping request failed: {type(e).__name__}", secret=secret, check="api-key-ping")
    if 200 <= resp.status_code < 400:
        return _confirmed(provider, f"api key ping accepted (status {resp.status_code})", secret=secret,
                          check="api-key-ping", evidence={"status_code": resp.status_code, "host": parsed.netloc.lower()})
    if resp.status_code in (401, 403):
        return _inconclusive(provider, f"api key rejected (status {resp.status_code})", secret=secret, check="api-key-ping")
    return _inconclusive(provider, f"api key ping inconclusive (status {resp.status_code})", secret=secret, check="api-key-ping")


def grade_secret(detector: str, secret: str, *, context: Optional[Dict[str, Any]] = None,
                 transport=None) -> Dict[str, Any]:
    """Grade one secret candidate. Never returns the raw secret."""
    context = context or {}
    det = (detector or "").lower()
    value = (secret or "").strip()
    if not value:
        return _inconclusive(det or "unknown", "empty secret value", secret=value)

    if "jwt" in det or _JWT_RE.match(value):
        return grade_jwt_weak_secret(value)

    access = str(context.get("aws_access_key_id") or "")
    aws_secret = str(context.get("aws_secret_access_key") or "")
    session_token = str(context.get("aws_session_token") or "")
    m = _AWS_ACCESS_RE.search(value)
    if m and not access:
        access = m.group(0)
    if not aws_secret and ("aws" in det) and _AWS_SECRET_RE.fullmatch(value):
        aws_secret = value
    if access and aws_secret:
        return grade_aws_sts(access, aws_secret, session_token, transport=transport)
    if "aws" in det or access or _AWS_ACCESS_RE.search(value):
        return _inconclusive("aws_sts", "aws key material incomplete for GetCallerIdentity", secret=access or value, check="GetCallerIdentity")

    ping_url = context.get("ping_url")
    if ping_url:
        header_name = str(context.get("header_name") or "Authorization")
        return grade_api_key_ping(str(ping_url), value, header_name=header_name, transport=transport)

    return _inconclusive(det or "unknown", "no safe liveness check available for this provider", secret=value)


def grade_trufflehog_payload(payload: Dict[str, Any], *, transport=None) -> Dict[str, Any]:
    """Grade trufflehog JSON payload using Raw field transiently (never persisted)."""
    detector = str(payload.get("DetectorName") or payload.get("DetectorType") or "unknown")
    raw = payload.get("Raw")
    raw_v = raw if isinstance(raw, str) else ""
    extra = payload.get("ExtraData") if isinstance(payload.get("ExtraData"), dict) else {}
    context: Dict[str, Any] = {}
    for k in ("account", "arn", "resource_type"):
        if extra.get(k):
            context[k] = extra[k]
    result = grade_secret(detector, raw_v, context=context, transport=transport)
    result["detector"] = detector
    result["verified_by_trufflehog"] = bool(payload.get("Verified"))
    return result


def format_verdict(result: Dict[str, Any]) -> str:
    provider = result.get("provider") or result.get("detector") or "unknown"
    status = result.get("status") or "INCONCLUSIVE"
    reason = result.get("reason") or ""
    check = result.get("check") or ""
    secret = result.get("secret") or "[REDACTED]"
    parts = [f"provider={provider}", f"status={status}"]
    if check:
        parts.append(f"check={check}")
    parts.append(f"secret={secret}")
    if reason:
        parts.append(f"reason={reason}")
    return " ".join(parts)
