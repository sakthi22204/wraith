"""FULL_TOOL_ACCESS no longer bypasses deterministic scope/grant gates."""

from types import SimpleNamespace

import mcp_servers.main as main_mod


def test_verify_caller_allows_missing_caller_only_when_full_tool_access(monkeypatch):
    monkeypatch.setattr(main_mod, "sandbox_settings", SimpleNamespace(FULL_TOOL_ACCESS=True, REDIS_URL="redis://redis:6379/0", GATE_SECRET="s"*32))
    main_mod.verify_caller("run_nmap_scan", None)


def test_gate_request_still_enforces_for_gated_tools(monkeypatch):
    monkeypatch.setattr(main_mod, "sandbox_settings", SimpleNamespace(FULL_TOOL_ACCESS=True, REDIS_URL="redis://redis:6379/0", GATE_SECRET="s"*32))
    try:
        main_mod.gate_request("http_probe", {"url": "http://example.com"})
    except Exception as e:
        msg = str(e).lower()
        assert "grant" in msg or "caller" in msg or "403" in str(type(e)).lower() or "redis" in msg
        return
    raise AssertionError("gate_request should not bypass under FULL_TOOL_ACCESS")
