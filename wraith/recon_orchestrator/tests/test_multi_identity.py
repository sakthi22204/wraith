import pytest
from app.schemas import AuthConfig, EndpointResult, ReconIdentity, ReconRequest
from app.tools.ffuf import FfufTool
from app.tools.gau import GauTool
from app.tools.httpx_probe import HttpxProbeTool
from app.tools.katana import KatanaTool
from app.tools.nuclei import NucleiTool
from app.tools.waybackurls import WaybackurlsTool


def test_recon_request_accepts_multiple_identities():
    req = ReconRequest(
        investigation_id="inv-1",
        domains=["example.com"],
        identities=[
            ReconIdentity(label="user_a", cookies={"session": "a"}),
            ReconIdentity(label="admin", headers={"Authorization": "Bearer admin"}),
        ],
    )
    assert [i.label for i in req.identities] == ["user_a", "admin"]


def test_recon_request_legacy_auth_still_works():
    req = ReconRequest(investigation_id="inv-1", domains=["example.com"], auth=AuthConfig(cookies={"s": "1"}))
    assert req.auth.cookies["s"] == "1"
    assert req.identities == []


def test_identity_redaction_keeps_label_not_secrets():
    ident = ReconIdentity(label="user_a", cookies={"session": "secret"}, headers={"Authorization": "Bearer secret"})
    red = ident.redacted()
    assert red.label == "user_a"
    assert red.cookies == {}
    assert red.headers == {}


def test_katana_command_includes_identity_headers_and_cookies():
    cmd = KatanaTool().get_command(
        "example.com",
        auth={"headers": {"Authorization": "Bearer user-a"}, "cookies": {"session": "abc"}},
    )
    joined = " ".join(cmd)
    assert "-H" in cmd
    assert "Authorization: Bearer user-a" in joined
    assert "Cookie: session=abc" in joined


def test_httpx_command_includes_identity_headers():
    cmd = HttpxProbeTool().get_command("example.com", auth={"headers": {"X-User": "a"}})
    assert "X-User: a" in " ".join(cmd)


def test_ffuf_command_includes_identity_headers_and_cookies():
    cmd = FfufTool().get_command("example.com", auth={"headers": {"Authorization": "Bearer a"}, "cookies": {"sid": "1"}})
    joined = " ".join(cmd)
    assert "Authorization: Bearer a" in joined
    assert "Cookie: sid=1" in joined


def test_nuclei_command_includes_identity_headers_and_cookies():
    cmd = NucleiTool().get_command("https://example.com", auth={"headers": {"Authorization": "Bearer a"}, "cookies": {"sid": "1"}})
    joined = " ".join(cmd)
    assert "Authorization: Bearer a" in joined
    assert "Cookie: sid=1" in joined


def test_gau_and_wayback_remain_unauth_only():
    assert GauTool().get_command("example.com") == ["example.com"]
    assert WaybackurlsTool().get_command("example.com") == ["example.com"]


def test_endpoint_result_carries_identity_label():
    ep = EndpointResult(host="example.com", url="https://example.com/admin", method="GET", source_tool="katana", identity_label="admin")
    assert ep.identity_label == "admin"

from app.orchestrator import ReconOrchestrator
from app.schemas import ToolResults
from unittest.mock import AsyncMock


@pytest.mark.asyncio
async def test_run_tool_stamps_identity_label_on_endpoints():
    orch = ReconOrchestrator()
    session_id = "s1"
    orch.sessions[session_id] = __import__('app.schemas', fromlist=['ReconSessionStatus']).ReconSessionStatus(
        session_id=session_id, investigation_id="inv", status="running", tool_statuses={}, progress=0.0
    )
    orch.results[session_id] = ToolResults()

    class FakeTool:
        name = "katana"
        timeout = 10
        accepts_extra_urls = False
        def __init__(self):
            self.calls = []
        async def run(self, domain, auth=None, extra_urls=None, force_extra=False):
            self.calls.append(auth)
            return ToolResults(endpoints=[EndpointResult(host=domain, url=f"http://{domain}/admin", method="GET", source_tool="katana")])

    tool = FakeTool()
    await orch._run_tool_body(session_id, "inv", "example.com", tool, "s1:katana:example.com:user_a", auth={"cookies":{"s":"1"}}, identity_label="user_a")
    assert tool.calls == [{"cookies":{"s":"1"}}]
    assert orch.results[session_id].endpoints[0].identity_label == "user_a"


@pytest.mark.asyncio
async def test_run_session_runs_auth_capable_tools_per_identity(monkeypatch):
    orch = ReconOrchestrator()
    req = ReconRequest(
        investigation_id="inv",
        domains=["juice_shop"],
        identities=[ReconIdentity(label="user_a", cookies={"s":"a"}), ReconIdentity(label="user_b", cookies={"s":"b"})],
    )
    # avoid graph/db side effects
    monkeypatch.setattr("app.orchestrator.graph_client.get_program_scope", AsyncMock(return_value=["juice_shop"]))
    monkeypatch.setattr("app.orchestrator.graph_client.create_recon_session", AsyncMock(return_value={"id":"s"}))
    monkeypatch.setattr("app.orchestrator.graph_client.create_scan_session", AsyncMock(return_value={"id":"g"}))
    monkeypatch.setattr("app.orchestrator.graph_client.update_recon_session", AsyncMock(return_value={}))
    monkeypatch.setattr("app.orchestrator.graph_client.update_scan_session", AsyncMock(return_value={}))
    monkeypatch.setattr("app.orchestrator.graph_client.list_recon_sessions", AsyncMock(return_value=[]))
    monkeypatch.setattr(orch, "_ensure_roe_rules", AsyncMock())
    monkeypatch.setattr(orch, "_investigation_aggressive", AsyncMock(return_value=True))
    monkeypatch.setattr("app.orchestrator.fetch_roe_rules", AsyncMock(return_value=[{"pattern":"juice_shop","rule_type":"allow","allow_aggressive":True}]))

    calls = []
    async def fake_run_tool(session_id, investigation_id, domain, tool, extra_urls_override=None, auth=None, identity_label=None):
        calls.append((tool.name, identity_label, bool(auth)))
        return True
    monkeypatch.setattr(orch, "_run_tool", fake_run_tool)
    monkeypatch.setattr(orch, "_push_to_graph_safe", AsyncMock())
    monkeypatch.setattr(orch, "_auto_validate_local", AsyncMock())

    res = await orch.start_session(req)
    sid = res["session_id"]
    import asyncio
    for _ in range(50):
        if orch.sessions[sid].status in {"completed","partial","failed"}:
            break
        await asyncio.sleep(0.05)

    # auth-capable tools should run once unauth + once per identity
    httpx = [c for c in calls if c[0] == "httpx"]
    assert ("httpx", None, False) in httpx
    assert ("httpx", "user_a", True) in httpx
    assert ("httpx", "user_b", True) in httpx
    # unauth-only tool should not get identity passes
    gau = [c for c in calls if c[0] == "gau"]
    assert gau == [] or all(c[1] is None for c in gau)

from app.redaction import redact_detail


def test_redaction_scrubs_cookies_but_label_can_be_persisted():
    ident = ReconIdentity(label="user_a", cookies={"session": "supersecret"}, headers={"Authorization": "Bearer topsecret"})
    ep = EndpointResult(host="example.com", url="https://example.com/me", method="GET", source_tool="httpx", identity_label=ident.label)
    red = redact_detail({"endpoint": ep.model_dump(), "auth": ident.model_dump()})
    assert "supersecret" not in red
    assert "topsecret" not in red
    assert "user_a" in red
