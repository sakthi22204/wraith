import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from unittest.mock import AsyncMock

from app.orchestrator import ReconOrchestrator
from app.schemas import EndpointResult, ReconIdentity, ReconRequest, ToolResults


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        # /public is always visible. /admin only when correct identity header/cookie present.
        if self.path == "/public":
            body = b"ok"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/admin":
            auth = self.headers.get("Authorization")
            cookie = self.headers.get("Cookie", "")
            if auth == "Bearer admin-token" or "session=admin" in cookie:
                body = b"admin"
                self.send_response(200)
            else:
                body = b"forbidden"
                self.send_response(403)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()

    def log_message(self, fmt, *args):
        return


@pytest.fixture
def login_gated_server():
    server = HTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    host, port = server.server_address
    try:
        yield f"http://{host}:{port}"
    finally:
        server.shutdown()
        server.server_close()
        t.join(timeout=2)


class AuthAwareProbeTool:
    """Integration fake: performs real HTTP against fixture, honors auth identity."""
    name = "httpx"
    timeout = 10
    accepts_extra_urls = False

    async def run(self, domain, auth=None, extra_urls=None, force_extra=False):
        import urllib.request
        base = domain if domain.startswith("http") else f"http://{domain}"
        headers = dict((auth or {}).get("headers") or {})
        cookies = (auth or {}).get("cookies") or {}
        if cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
        results = ToolResults()
        for path in ["/public", "/admin"]:
            req = urllib.request.Request(base + path, headers=headers, method="GET")
            try:
                with urllib.request.urlopen(req, timeout=5) as resp:
                    status = resp.status
            except Exception as e:
                status = getattr(getattr(e, "response", None), "status_code", None) or getattr(e, "code", 0)
            if status == 200:
                results.endpoints.append(EndpointResult(
                    host="127.0.0.1",
                    url=base + path,
                    method="GET",
                    source_tool=self.name,
                ))
        return results


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authenticated_recon_discovers_login_gated_endpoint_and_records_identity(login_gated_server, monkeypatch):
    orch = ReconOrchestrator()
    # use only our auth-aware tool to keep test deterministic/local
    orch.tools = [AuthAwareProbeTool()]
    orch.subfinder = orch.tools[0]
    orch.httpx_probe = orch.tools[0]
    orch.katana = orch.tools[0]
    orch.naabu = orch.tools[0]
    orch.dnsx = orch.tools[0]
    orch.nmap = orch.tools[0]
    orch.tlsx = orch.tools[0]
    orch.nuclei = orch.tools[0]
    orch.gau = orch.tools[0]
    orch.waybackurls = orch.tools[0]
    orch.ffuf = orch.tools[0]
    orch.kiterunner = orch.tools[0]
    orch.linkfinder = orch.tools[0]
    orch.secretfinder = orch.tools[0]
    orch.trufflehog = orch.tools[0]
    orch.gittools = orch.tools[0]
    orch.wpscan = orch.tools[0]
    orch.cloud_enum = orch.tools[0]

    pushed = []
    async def fake_upsert_endpoint(host_id, endpoint):
        pushed.append(endpoint.model_dump())
        return {"id": f"ep-{len(pushed)}"}
    domain = login_gated_server
    monkeypatch.setattr("app.orchestrator.graph_client.get_program_scope", AsyncMock(return_value=[domain]))
    monkeypatch.setattr("app.orchestrator.graph_client.get_investigation_scope", AsyncMock(return_value=[domain]))
    monkeypatch.setattr("app.orchestrator.graph_client.create_recon_session", AsyncMock(return_value={"id":"s"}))
    monkeypatch.setattr("app.orchestrator.graph_client.create_scan_session", AsyncMock(return_value={"id":"g"}))
    monkeypatch.setattr("app.orchestrator.graph_client.update_recon_session", AsyncMock(return_value={}))
    monkeypatch.setattr("app.orchestrator.graph_client.update_scan_session", AsyncMock(return_value={}))
    monkeypatch.setattr("app.orchestrator.graph_client.list_recon_sessions", AsyncMock(return_value=[]))
    monkeypatch.setattr("app.orchestrator.graph_client.upsert_host", AsyncMock(return_value={"id":"host-1"}))
    monkeypatch.setattr("app.orchestrator.graph_client.upsert_endpoint", fake_upsert_endpoint)
    monkeypatch.setattr("app.orchestrator.graph_client.upsert_port", AsyncMock(return_value={"id":"p"}))
    monkeypatch.setattr("app.orchestrator.graph_client.upsert_parameter", AsyncMock(return_value={"id":"param"}))
    monkeypatch.setattr("app.orchestrator.graph_client.create_finding", AsyncMock(return_value={"id":"f"}))
    monkeypatch.setattr(orch, "_ensure_roe_rules", AsyncMock())
    monkeypatch.setattr(orch, "_investigation_aggressive", AsyncMock(return_value=True))
    monkeypatch.setattr("app.orchestrator.fetch_roe_rules", AsyncMock(return_value=[{"pattern":domain,"rule_type":"allow","allow_aggressive":True}]))
    monkeypatch.setattr(orch, "_auto_validate_local", AsyncMock())
    monkeypatch.setattr(orch, "_is_local_target", staticmethod(lambda _d: False))

    req = ReconRequest(
        investigation_id="inv-1",
        domains=[domain],
        identities=[
            ReconIdentity(label="user_a", headers={"Authorization": "Bearer wrong"}),
            ReconIdentity(label="admin", headers={"Authorization": "Bearer admin-token"}),
        ],
    )
    res = await orch.start_session(req)
    sid = res["session_id"]
    for _ in range(200):
        if orch.sessions[sid].status in {"completed", "partial", "failed"}:
            break
        await asyncio.sleep(0.05)

    session = orch.sessions[sid]
    assert session.status in {"completed", "partial"}, session.logs

    pushed_admin = [p for p in pushed if p["url"].endswith("/admin")]
    pushed_public = [p for p in pushed if p["url"].endswith("/public")]
    assert pushed_public, f"public endpoint not discovered/persisted: {pushed} logs={session.logs}"
    # admin endpoint discovered only by admin identity
    assert pushed_admin, f"admin endpoint not discovered/persisted: {pushed} logs={session.logs}"
    assert {p["identity_label"] for p in pushed_admin} == {"admin"}
    # no secrets leaked in stored endpoint payload
    assert "admin-token" not in json.dumps(pushed)
    assert "Bearer wrong" not in json.dumps(pushed)
