"""OWASP ZAP adapter exposed as gated MCP tools.

ZAP runs as a separate container, so this server speaks its JSON API rather
than spawning a process. Both tools still obey the same contract as the rest of
the stack: the runner has already checked the killswitch, scope, aggressiveness
and rate limit, and the sandbox gate independently re-checks the signed grant
and scope before this module is reached.

The two modes are deliberately different:

* ``run_zap_baseline`` is a spider plus ZAP's passive scanner. It sends only
  ordinary requests, so it does not require an aggressive authorization.
* ``run_zap_active`` runs ZAP's active scanner, which sends attack payloads and
  therefore only ever arrives through the runner's aggressive-action path.

Findings are returned as text observations and persisted by the runner's
existing graph sync. They remain UNCONFIRMED evidence in the graph; ZAP's
severity is a lead, not a validation verdict.
"""

import asyncio
import json
import os
import re
import socket
import uuid
from typing import Dict, List, Optional
from urllib.parse import urlencode, urlsplit

import httpx

from .common.base_server import BaseSecurityServer
from .common.header_proxy import HeaderInjectingProxy
from .common.parsers import ZapResult

ZAP_API_URL = os.getenv("ZAP_API_URL", "http://zap:8080").rstrip("/")
ZAP_API_KEY = os.getenv("ZAP_API_KEY", "")
ZAP_TIMEOUT_SECONDS = int(os.getenv("ZAP_TIMEOUT_SECONDS", "600"))
ZAP_POLL_SECONDS = 1.0
ZAP_PROXY_LOCK_KEY = "zap:proxy:lock"
ZAP_PROXY_LOCK_WAIT_SECONDS = int(os.getenv("ZAP_PROXY_LOCK_WAIT_SECONDS", "120"))
ZAP_PROXY_LOCK_TTL_SECONDS = int(os.getenv("ZAP_PROXY_LOCK_TTL_SECONDS", "900"))
ZAP_SESSION_FLUSH_WAIT_SECONDS = float(os.getenv("ZAP_SESSION_FLUSH_WAIT_SECONDS", "1.0"))
REDIS_URL = os.getenv("REDIS_URL", "redis://redis:6379/0")


class ZapError(RuntimeError):
    """ZAP could not be reached or refused the request."""


class ZapProxyLockError(ZapError):
    """The shared ZAP proxy lock could not be acquired."""


class ZapServer(BaseSecurityServer):
    def __init__(self):
        super().__init__("ZAP Server")
        self._redis = None
        # Every provider registers its inner MCP tools in __init__; without this
        # the outer run_zap_* wrapper reaches an empty inner server and fails
        # with "Unknown tool", which the runner only sees as an opaque 500.
        self.setup_tools()

    async def _redis_client(self):
        if self._redis is None:
            try:
                from redis.asyncio import Redis
            except Exception as exc:  # pragma: no cover - dependency present in sandbox
                raise ZapProxyLockError("redis.asyncio unavailable; refusing shared ZAP auth scan") from exc
            self._redis = Redis.from_url(REDIS_URL, socket_timeout=3, socket_connect_timeout=3, decode_responses=True)
        return self._redis

    async def _acquire_proxy_lock(self, headers: Optional[List[str]]) -> Optional[str]:
        if not headers:
            return None
        client = await self._redis_client()
        token = str(uuid.uuid4())
        deadline = asyncio.get_running_loop().time() + max(1, ZAP_PROXY_LOCK_WAIT_SECONDS)
        while True:
            try:
                acquired = await client.set(
                    ZAP_PROXY_LOCK_KEY, token, nx=True, ex=max(30, ZAP_PROXY_LOCK_TTL_SECONDS)
                )
            except Exception as exc:
                raise ZapProxyLockError(f"redis unavailable for zap:proxy lock: {type(exc).__name__}") from exc
            if acquired:
                return token
            if asyncio.get_running_loop().time() >= deadline:
                raise ZapProxyLockError("timed out waiting for zap:proxy lock")
            await asyncio.sleep(0.5)

    async def _release_proxy_lock(self, token: Optional[str]) -> None:
        if not token:
            return
        client = await self._redis_client()
        try:
            await client.eval(
                "if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('del', KEYS[1]) else return 0 end",
                1,
                ZAP_PROXY_LOCK_KEY,
                token,
            )
        except Exception:
            self.logger.warning("Failed to release zap:proxy lock; TTL will expire it")

    @staticmethod
    def _is_http_target(url: str) -> bool:
        return urlsplit(str(url)).scheme.lower() == "http"

    @staticmethod
    def _zap_peer() -> str:
        host = urlsplit(ZAP_API_URL).hostname or "zap"
        try:
            return socket.gethostbyname(host)
        except Exception:
            return host

    @staticmethod
    def _headers_map(headers: Optional[List[str]]) -> Dict[str, str]:
        out: Dict[str, str] = {}
        for h in headers or []:
            if not h or ":" not in str(h):
                continue
            name, value = str(h).split(":", 1)
            name = name.strip()
            value = value.strip()
            if not name or not value or "\n" in name or "\r" in name or "\n" in value or "\r" in value:
                continue
            out[name] = value
        return out

    async def _set_upstream_proxy(self, client: httpx.AsyncClient, host: str, port: int) -> None:
        await self._action(client, "network", "action/setHttpProxy",
                           host=host, port=str(port), realm="", username="", password="")
        await self._action(client, "network", "action/setHttpProxyEnabled", enabled="true")

    async def _clear_upstream_proxy(self, client: httpx.AsyncClient) -> None:
        try:
            await self._action(client, "network", "action/setHttpProxyEnabled", enabled="false")
        except Exception:
            pass
        try:
            # Replace any injected host:port with inert localhost default.
            await self._action(client, "network", "action/setHttpProxy",
                               host="localhost", port="8081", realm="", username="", password="")
        except Exception:
            pass

    async def _assert_no_auth_remnants(self, client: httpx.AsyncClient, header_names: List[str]) -> None:
        try:
            rules = (await self._get(client, "replacer", "view/rules")).get("rules", [])
        except Exception as exc:
            raise ZapError(f"unable to verify ZAP replacer state: {type(exc).__name__}") from exc
        for rule in rules or []:
            if not isinstance(rule, dict):
                continue
            desc = str(rule.get("description") or "")
            if desc.startswith("wraith-auth-"):
                raise ZapError("ZAP replacer auth remnants detected after cleanup")
        try:
            enabled = str((await self._get(client, "network", "view/isHttpProxyEnabled")).get("isHttpProxyEnabled", ""))
            cfg = (await self._get(client, "network", "view/getHttpProxy")).get("getHttpProxy", {})
            host = str((cfg or {}).get("host") or "")
            port = str((cfg or {}).get("port") or "")
            if enabled.lower() == "true" or host not in {"", "localhost"} or port not in {"", "8081", "8090"}:
                raise ZapError("ZAP upstream proxy state not clean after auth scan")
        except ZapError:
            raise
        except Exception as exc:
            raise ZapError(f"unable to verify ZAP proxy state: {type(exc).__name__}") from exc

    def _api_key(self) -> str:
        if not ZAP_API_KEY:
            raise ZapError("ZAP_API_KEY is not configured; refusing to contact ZAP")
        return ZAP_API_KEY

    def _url(self, component: str, view: str, **params) -> str:
        query = {"apikey": self._api_key()}
        query.update({k: v for k, v in params.items() if v is not None})
        return f"{ZAP_API_URL}/JSON/{component}/{view}/?{urlencode(query)}"

    @staticmethod
    def _safe_error(exc: Exception) -> str:
        msg = f"{type(exc).__name__}: {exc}"
        return re.sub(r"(?i)(apikey|api_key|token|password|secret)=([^\s&]+)", r"\1=[REDACTED]", msg)

    async def _get(self, client: httpx.AsyncClient, component: str, view: str, **params):
        response = await client.get(self._url(component, view, **params))
        response.raise_for_status()
        data = response.json()
        if not isinstance(data, dict):
            raise ZapError(f"ZAP returned a non-object response for {component}/{view}")
        return data

    async def _action(self, client: httpx.AsyncClient, component: str, action: str,
                      **params):
        # ZAP's REST actions accept GET, and its POST handler rejects the
        # content type httpx sends for an empty body. Actions have no request
        # body here, so GET is the reliable form.
        response = await client.get(self._url(component, action, **params))
        response.raise_for_status()
        data = response.json()
        if not isinstance(data, dict):
            raise ZapError(f"ZAP returned a non-object response for {component}/{action}")
        return data

    @staticmethod
    def _scan_id(data: dict) -> Optional[str]:
        value = data.get("scan")
        return str(value) if value is not None else None

    async def _wait_for_status(self, client: httpx.AsyncClient, component: str,
                               scan_id: str) -> None:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + ZAP_TIMEOUT_SECONDS
        while loop.time() < deadline:
            data = await self._get(client, component, "view/status", scanId=scan_id)
            status = str(data.get("status", "0"))
            if status == "100":
                return
            await asyncio.sleep(ZAP_POLL_SECONDS)
        raise ZapError(f"ZAP {component} scan {scan_id} did not finish within {ZAP_TIMEOUT_SECONDS}s")

    async def _stop_scan(self, client: httpx.AsyncClient, component: str,
                         scan_id: str) -> None:
        try:
            await self._action(client, component, "action/stop", scanId=scan_id)
        except Exception:
            pass

    async def _wait_for_passive(self, client: httpx.AsyncClient) -> None:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + ZAP_TIMEOUT_SECONDS
        while loop.time() < deadline:
            data = await self._get(client, "pscan", "view/recordsToScan")
            remaining = str(data.get("recordsToScan", "0"))
            if remaining == "0":
                return
            await asyncio.sleep(ZAP_POLL_SECONDS)
        raise ZapError(f"ZAP passive scanner did not finish within {ZAP_TIMEOUT_SECONDS}s")

    async def _alerts(self, client: httpx.AsyncClient, url: str) -> List[dict]:
        data = await self._get(client, "core", "view/alerts", baseurl=url)
        alerts = data.get("alerts", [])
        return alerts if isinstance(alerts, list) else []

    @staticmethod
    def _finding_lines(alerts: List[dict]) -> List[str]:
        findings: List[str] = []
        for alert in alerts:
            if not isinstance(alert, dict):
                continue
            name = str(alert.get("alert") or alert.get("name") or "ZAP alert").strip()
            risk = str(alert.get("risk") or alert.get("riskdesc") or "Informational").strip()
            url = str(alert.get("url") or "").strip()
            parameter = str(alert.get("param") or "").strip()
            suffix = f" at {url}" if url else ""
            if parameter:
                suffix += f" (parameter: {parameter})"
            findings.append(f"[{risk}] {name}{suffix}")
        return findings

    async def _scan(self, url: str, active: bool, headers: Optional[List[str]] = None) -> ZapResult:
        self.validate_url(url)
        tool = "zap_active" if active else "zap_baseline"
        if not ZAP_API_KEY:
            return ZapResult(
                tool=tool, target=url, findings=[], inconclusive=True,
                raw_output="ZAP_API_KEY is not configured; no scan was started.",
            )

        scan_id = None
        component = "ascan" if active else "spider"
        lock_token: Optional[str] = None
        header_map = self._headers_map(headers)
        if header_map and not self._is_http_target(url):
            return ZapResult(
                tool=tool, target=url, findings=[], inconclusive=True,
                raw_output="HTTPS target with secret auth headers is refused: ZAP Replacer would store secrets in ZAP state and proxy header injection cannot mutate TLS. Use an HTTP target or a tool-native secret-safe path.",
            )
        proxy: Optional[HeaderInjectingProxy] = None
        proxy_configured = False
        try:
            lock_token = await self._acquire_proxy_lock(list(header_map.keys()) or None)
            async with httpx.AsyncClient(timeout=60.0) as client:
                try:
                    version = (await self._get(client, "core", "view/version")).get("version")
                    await self._assert_no_auth_remnants(client, list(header_map.keys()))
                    if header_map:
                        proxy = HeaderInjectingProxy(header_map, bind_host="0.0.0.0",
                                                     allowed_peers={self._zap_peer()})
                        await proxy.start()
                        await self._set_upstream_proxy(client, socket.gethostname(), int(proxy.port))
                        proxy_configured = True
                    spider_id = self._scan_id(await self._action(
                        client, "spider", "action/scan", url=url, recurse="true"))
                    if not spider_id:
                        raise ZapError("ZAP did not return a spider scan id")
                    await self._wait_for_status(client, "spider", spider_id)

                    if active:
                        scan_id = self._scan_id(await self._action(
                            client, "ascan", "action/scan", url=url,
                            recurse="true", inScopeOnly="false"))
                        if not scan_id:
                            raise ZapError("ZAP did not return an active scan id")
                        await self._wait_for_status(client, "ascan", scan_id)
                    else:
                        await self._wait_for_passive(client)

                    alerts = await self._alerts(client, url)
                    raw = json.dumps({
                        "zap_version": version, "active": active, "alert_count": len(alerts),
                        "auth_headers_applied": bool(header_map),
                        "auth_delivery": "localhost_proxy" if header_map else "none",
                    }, indent=2)
                    return ZapResult(
                        tool=tool, target=url, findings=self._finding_lines(alerts),
                        inconclusive=False, raw_output=raw,
                    )
                finally:
                    if proxy_configured or header_map:
                        try:
                            await self._clear_upstream_proxy(client)
                        except Exception:
                            pass
                        try:
                            await asyncio.sleep(max(0.0, ZAP_SESSION_FLUSH_WAIT_SECONDS))
                        except Exception:
                            pass
                        try:
                            await self._assert_no_auth_remnants(client, list(header_map.keys()))
                        except Exception as cleanup_exc:
                            self.logger.warning("ZAP auth cleanup verification failed: %s", type(cleanup_exc).__name__)
                            raise
        except Exception as exc:
            if scan_id:
                try:
                    async with httpx.AsyncClient(timeout=10.0) as stop_client:
                        await self._stop_scan(stop_client, component, scan_id)
                except Exception:
                    pass
            # Best-effort second cleanup if the in-scan finally could not run/verify.
            if header_map:
                try:
                    async with httpx.AsyncClient(timeout=10.0) as cleanup_client:
                        await self._clear_upstream_proxy(cleanup_client)
                except Exception:
                    pass
            return ZapResult(
                tool=tool, target=url, findings=[], inconclusive=True,
                raw_output=self._safe_error(exc),
            )
        finally:
            if proxy is not None:
                try:
                    await proxy.close()
                except Exception:
                    pass
            await self._release_proxy_lock(lock_token)

    async def _seed_auth_headers(self, client: httpx.AsyncClient, headers: Optional[List[str]], rule_ids: List[str]) -> None:
        # Legacy replacer path removed: secrets must not be stored in ZAP state.
        return

    async def _cleanup_auth_headers(self, client: httpx.AsyncClient, rule_ids: List[str]) -> None:
        # Legacy replacer path removed.
        return

    def setup_tools(self):
        @self.mcp.tool()
        async def run_zap_baseline(url: str, headers: Optional[List[str]] = None, caller: Optional[str] = None) -> ZapResult:
            """Spider a URL and collect ZAP's passive findings.

            Sends only ordinary requests and does not use attack payloads.
            Gated on scope and a signed grant; findings remain unconfirmed
            evidence until independently validated.
            """
            self.verify_caller("run_zap_baseline", caller)
            return await self._scan(url, active=False, headers=headers)

        @self.mcp.tool()
        async def run_zap_active(url: str, headers: Optional[List[str]] = None, caller: Optional[str] = None) -> ZapResult:
            """Run ZAP's active scanner against a URL.

            Sends attack payloads, so the runner only dispatches this action
            when the covering scope rule carries ``allow_aggressive``. Gated on
            scope and a signed grant; findings remain unconfirmed evidence until
            independently validated.
            """
            self.verify_caller("run_zap_active", caller)
            return await self._scan(url, active=True, headers=headers)
