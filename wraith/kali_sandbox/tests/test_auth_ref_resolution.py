import json
import pytest
from types import SimpleNamespace

import mcp_servers.main as main


class FakeRedis:
    def __init__(self, raw=None, exc=None):
        self.raw = raw
        self.exc = exc
    def get(self, key):
        if self.exc:
            raise self.exc
        return self.raw


@pytest.fixture(autouse=True)
def _fake_gate(monkeypatch):
    object.__setattr__(main.sandbox_settings, "FULL_TOOL_ACCESS", False)
    monkeypatch.setattr(main, "GATED_NETWORK_TOOLS", {"run_nikto", "browser_probe"})
    monkeypatch.setattr(main, "authorization_context", lambda **kw: {"payload": {"inv": "inv1"}, "caller": "exploit_agent"})


def test_apply_auth_ref_maps_headers_and_strips_ref(monkeypatch):
    rec = {"investigation_id": "inv1", "tool": "run_nikto", "auth": {"headers": {"Authorization": "Bearer secret"}, "cookies": {"session": "abc"}}}
    monkeypatch.setattr("mcp_servers.common.auth_context_store._client", lambda: FakeRedis(json.dumps(rec)))
    body = main._apply_auth_ref("run_nikto", {"url": "https://x", "auth_ref": "r1"}, {"payload": {"inv": "inv1"}})
    assert "auth_ref" not in body
    assert any(h.lower().startswith("authorization: bearer secret") for h in body.get("headers", []))


def test_apply_auth_ref_rejects_invalid(monkeypatch):
    monkeypatch.setattr("mcp_servers.common.auth_context_store._client", lambda: FakeRedis(None))
    with pytest.raises(Exception):
        main._apply_auth_ref("run_nikto", {"url": "https://x", "auth_ref": "bad"}, {"payload": {"inv": "inv1"}})
