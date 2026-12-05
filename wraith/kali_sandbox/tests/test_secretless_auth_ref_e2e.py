import json
import pytest
from fastapi.responses import JSONResponse

import mcp_servers.main as main


class FakeRedis:
    def __init__(self):
        self.store = {}
    def setex(self, k, ttl, v):
        self.store[k] = v
    def get(self, k):
        return self.store.get(k)


@pytest.mark.asyncio
async def test_auth_ref_resolved_server_side_and_not_forwarded(monkeypatch):
    fake = FakeRedis()
    rec = {"investigation_id":"inv1","tool":"browser_probe","auth":{"headers":{"X-Test":"1"},"cookies":{"s":"v"}}}
    fake.setex("scoped_auth:r1", 300, json.dumps(rec))
    monkeypatch.setattr("mcp_servers.common.auth_context_store._client", lambda: fake)
    monkeypatch.setattr(main, "verify_caller", lambda *a, **k: None)
    monkeypatch.setattr(main, "gate_request", lambda *a, **k: {"payload":{"inv":"inv1"}})
    seen = {}
    async def fake_call_tool(name, body):
        seen["name"] = name
        seen["body"] = body
        return [{"status":"ok"}]
    monkeypatch.setattr(main.mcp, "call_tool", fake_call_tool)

    class Req:
        path_params={"tool_name":"browser_probe"}
        headers={"X-Wraith-Caller":"exploit_agent","X-Wraith-Grant":"g"}
        async def json(self):
            return {"url":"https://example.com","auth_ref":"r1"}

    resp = await main.call_tool_internal(Req())
    assert isinstance(resp, JSONResponse)
    assert seen["body"].get("headers",{}).get("X-Test") == "1"
    assert seen["body"].get("cookies",{}).get("s") == "v"
    assert "auth_ref" not in seen["body"]
