"""The ZAP adapter must turn scanner state into an honest tri-state result.

ZAP is an external service, so every failure mode here is an infrastructure
failure rather than a clean scan: a missing key, an unreachable daemon, a scan
that times out. Each of those must be `inconclusive=True`; reporting no findings
from a scan that never ran is the same dangerous clean-target claim the sqlmap
and metasploit verdicts were fixed for.
"""

import pytest

from mcp_servers import zap_server
from mcp_servers.zap_server import ZapServer


def test_both_tools_are_registered_on_the_inner_server():
    srv = ZapServer()
    assert srv.mcp._tool_manager.get_tool("run_zap_baseline") is not None
    assert srv.mcp._tool_manager.get_tool("run_zap_active") is not None


@pytest.mark.asyncio
async def test_missing_api_key_never_contacts_zap(monkeypatch):
    async def _must_not_run(*args, **kwargs):
        raise AssertionError("network call made without an API key")

    monkeypatch.setattr(zap_server, "ZAP_API_KEY", "")
    srv = ZapServer()
    monkeypatch.setattr(srv, "_get", _must_not_run)
    monkeypatch.setattr(srv, "_action", _must_not_run)

    result = await srv._scan("http://juice_shop:3000/", active=False)

    assert result.inconclusive is True
    assert result.findings == []
    assert "ZAP_API_KEY" in result.raw_output


@pytest.mark.asyncio
async def test_baseline_spiders_and_runs_only_passive_scan(monkeypatch):
    calls = []

    async def fake_get(client, component, view, **params):
        calls.append((component, view))
        if (component, view) == ("core", "view/version"):
            return {"version": "2.15.0"}
        if (component, view) == ("network", "view/isHttpProxyEnabled"):
            return {"isHttpProxyEnabled": "false"}
        if (component, view) == ("network", "view/getHttpProxy"):
            return {"getHttpProxy": {"host": "localhost", "port": "8081"}}
        if (component, view) == ("replacer", "view/rules"):
            return {"rules": []}
        if (component, view) == ("spider", "view/status"):
            return {"status": "100"}
        if (component, view) == ("pscan", "view/recordsToScan"):
            return {"recordsToScan": "0"}
        if (component, view) == ("core", "view/alerts"):
            return {"alerts": [
                {"alert": "Missing Anti-clickjacking Header", "risk": "Medium",
                 "url": "http://juice_shop:3000/"},
                {"alert": "X-Content-Type-Options Header Missing",
                 "risk": "Low", "url": "http://juice_shop:3000/login"},
            ]}
        raise AssertionError(f"unexpected GET {component}/{view}")

    async def fake_action(client, component, action, **params):
        calls.append((component, action))
        if (component, action) == ("spider", "action/scan"):
            return {"scan": "1"}
        raise AssertionError(f"baseline must not start {component}/{action}")

    monkeypatch.setattr(zap_server, "ZAP_API_KEY", "test-key")
    srv = ZapServer()
    monkeypatch.setattr(srv, "_get", fake_get)
    monkeypatch.setattr(srv, "_action", fake_action)

    result = await srv._scan("http://juice_shop:3000/", active=False)

    assert result.inconclusive is False
    assert result.tool == "zap_baseline"
    assert ("spider", "action/scan") in calls
    assert not any("ascan" in call for call in calls)
    assert len(result.findings) == 2
    assert "Missing Anti-clickjacking Header" in result.findings[0]


@pytest.mark.asyncio
async def test_active_scan_runs_ascan_and_keeps_findings_unconfirmed(monkeypatch):
    calls = []

    async def fake_get(client, component, view, **params):
        calls.append((component, view))
        if (component, view) == ("core", "view/version"):
            return {"version": "2.15.0"}
        if (component, view) == ("network", "view/isHttpProxyEnabled"):
            return {"isHttpProxyEnabled": "false"}
        if (component, view) == ("network", "view/getHttpProxy"):
            return {"getHttpProxy": {"host": "localhost", "port": "8081"}}
        if (component, view) == ("replacer", "view/rules"):
            return {"rules": []}
        if (component, view) == ("spider", "view/status"):
            return {"status": "100"}
        if (component, view) == ("ascan", "view/status"):
            return {"status": "100"}
        if (component, view) == ("core", "view/alerts"):
            return {"alerts": [{"alert": "SQL Injection", "risk": "High",
                                 "url": "http://juice_shop:3000/", "param": "q"}]}
        raise AssertionError(f"unexpected GET {component}/{view}")

    async def fake_action(client, component, action, **params):
        calls.append((component, action))
        if (component, action) in (("spider", "action/scan"), ("ascan", "action/scan")):
            return {"scan": "1"}
        raise AssertionError(f"unexpected action {component}/{action}")

    monkeypatch.setattr(zap_server, "ZAP_API_KEY", "test-key")
    srv = ZapServer()
    monkeypatch.setattr(srv, "_get", fake_get)
    monkeypatch.setattr(srv, "_action", fake_action)

    result = await srv._scan("http://juice_shop:3000/", active=True)

    assert result.inconclusive is False
    assert result.tool == "zap_active"
    assert ("ascan", "action/scan") in calls
    assert result.findings == ["[High] SQL Injection at http://juice_shop:3000/ (parameter: q)"]
    assert "UNCONFIRMED" not in result.raw_output


@pytest.mark.asyncio
async def test_scan_failure_is_inconclusive_not_clean(monkeypatch):
    async def failing_get(client, component, view, **params):
        raise RuntimeError("daemon unreachable")

    monkeypatch.setattr(zap_server, "ZAP_API_KEY", "test-key")
    srv = ZapServer()
    monkeypatch.setattr(srv, "_get", failing_get)

    result = await srv._scan("http://juice_shop:3000/", active=False)

    assert result.inconclusive is True
    assert result.findings == []
    assert "daemon unreachable" in result.raw_output


@pytest.mark.asyncio
async def test_auth_headers_use_local_proxy_not_replacer(monkeypatch):
    calls = []
    started = {"proxy": False}
    canary = "SLICEA_CANARY_SECRET_9f3a"

    async def fake_get(client, component, view, **params):
        calls.append(("GET", component, view, params))
        if (component, view) == ("core", "view/version"):
            return {"version": "2.17.0"}
        if (component, view) == ("network", "view/isHttpProxyEnabled"):
            return {"isHttpProxyEnabled": "true" if started["proxy"] else "false"}
        if (component, view) == ("network", "view/getHttpProxy"):
            if started["proxy"]:
                return {"getHttpProxy": {"host": "kali_sandbox", "port": "12345"}}
            return {"getHttpProxy": {"host": "localhost", "port": "8081"}}
        if (component, view) == ("replacer", "view/rules"):
            return {"rules": []}
        if (component, view) == ("spider", "view/status"):
            return {"status": "100"}
        if (component, view) == ("pscan", "view/recordsToScan"):
            return {"recordsToScan": "0"}
        if (component, view) == ("core", "view/alerts"):
            return {"alerts": []}
        raise AssertionError(f"unexpected GET {component}/{view}")

    async def fake_action(client, component, action, **params):
        calls.append(("ACT", component, action, params))
        if (component, action) == ("network", "action/setHttpProxy"):
            if params.get("host") not in {"localhost"}:
                started["proxy"] = True
            return {"Result": "OK"}
        if (component, action) == ("network", "action/setHttpProxyEnabled"):
            started["proxy"] = params.get("enabled") == "true"
            return {"Result": "OK"}
        if (component, action) == ("spider", "action/scan"):
            return {"scan": "1"}
        if component == "replacer":
            raise AssertionError("replacer must not be used for auth secrets")
        raise AssertionError(f"unexpected action {component}/{action}")

    class DummyProxy:
        port = 12345
        async def start(self): return self
        async def close(self): return None

    monkeypatch.setattr(zap_server, "ZAP_API_KEY", "test-key")
    srv = ZapServer()
    monkeypatch.setattr(srv, "_get", fake_get)
    monkeypatch.setattr(srv, "_action", fake_action)
    monkeypatch.setattr(zap_server, "HeaderInjectingProxy", lambda *a, **k: DummyProxy())
    monkeypatch.setattr(zap_server.socket, "gethostname", lambda: "kali_sandbox")

    result = await srv._scan("http://dvwa/login.php", active=False, headers=[f"Authorization: Bearer {canary}"])

    assert result.inconclusive is False
    assert not any(c[:3] == ("ACT", "replacer", "action/addRule") for c in calls)
    assert not any(c[:3] == ("ACT", "replacer", "action/removeRule") for c in calls)
    assert any(c[:3] == ("ACT", "network", "action/setHttpProxyEnabled") and c[3].get("enabled") == "false" for c in calls)
    assert "localhost_proxy" in result.raw_output
    assert canary not in str(calls)
    assert canary not in result.raw_output


@pytest.mark.asyncio
async def test_https_auth_headers_refused_before_sending_secret(monkeypatch):
    canary = "SLICEA_CANARY_SECRET_9f3a"
    called = {"net": False}

    async def fake_get(*args, **kwargs):
        called["net"] = True
        return {}

    monkeypatch.setattr(zap_server, "ZAP_API_KEY", "test-key")
    srv = ZapServer()
    monkeypatch.setattr(srv, "_get", fake_get)

    result = await srv._scan("https://dvwa/login.php", active=False, headers=[f"Authorization: Bearer {canary}"])

    assert result.inconclusive is True
    assert called["net"] is False
    assert "HTTPS target with secret auth headers is refused" in result.raw_output
    assert canary not in result.raw_output


@pytest.mark.asyncio
async def test_auth_proxy_reset_on_mid_scan_exception(monkeypatch):
    calls = []
    state = {"proxy_enabled": False, "proxy_host": "localhost", "proxy_port": "8081", "rules": []}
    canary = "SLICEA_CANARY_SECRET_9f3a"

    async def fake_get(client, component, view, **params):
        calls.append(("GET", component, view, dict(params)))
        if (component, view) == ("core", "view/version"):
            return {"version": "2.17.0"}
        if (component, view) == ("replacer", "view/rules"):
            return {"rules": list(state["rules"])}
        if (component, view) == ("network", "view/isHttpProxyEnabled"):
            return {"isHttpProxyEnabled": "true" if state["proxy_enabled"] else "false"}
        if (component, view) == ("network", "view/getHttpProxy"):
            return {"getHttpProxy": {"host": state["proxy_host"], "port": str(state["proxy_port"])}}
        if (component, view) == ("spider", "view/status"):
            raise RuntimeError("simulated crash mid-scan")
        raise AssertionError(f"unexpected GET {component}/{view} {params}")

    async def fake_action(client, component, action, **params):
        calls.append(("ACT", component, action, dict(params)))
        if (component, action) == ("network", "action/setHttpProxy"):
            state["proxy_host"] = params.get("host")
            state["proxy_port"] = params.get("port")
            return {"Result": "OK"}
        if (component, action) == ("network", "action/setHttpProxyEnabled"):
            state["proxy_enabled"] = str(params.get("enabled")).lower() == "true"
            return {"Result": "OK"}
        if (component, action) == ("spider", "action/scan"):
            return {"scan": "7"}
        if component == "replacer":
            raise AssertionError("replacer must not be used for auth secrets")
        raise AssertionError(f"unexpected action {component}/{action} {params}")

    class DummyProxy:
        port = 12345
        closed = False
        async def start(self): return self
        async def close(self): self.closed = True

    proxy = DummyProxy()
    monkeypatch.setattr(zap_server, "ZAP_API_KEY", "test-key")
    srv = ZapServer()
    monkeypatch.setattr(srv, "_get", fake_get)
    monkeypatch.setattr(srv, "_action", fake_action)
    monkeypatch.setattr(zap_server, "HeaderInjectingProxy", lambda *a, **k: proxy)
    monkeypatch.setattr(zap_server.socket, "gethostname", lambda: "kali_sandbox")

    result = await srv._scan("http://dvwa/login.php", active=False, headers=[f"Authorization: Bearer {canary}"])

    assert result.inconclusive is True
    assert "simulated crash mid-scan" in result.raw_output
    assert proxy.closed is True
    assert state["proxy_enabled"] is False
    assert state["proxy_host"] == "localhost"
    assert state["proxy_port"] in {"8081", 8081}
    assert state["rules"] == []
    assert not any(c[:3] == ("ACT", "replacer", "action/addRule") for c in calls)
    assert canary not in str(calls)
    assert canary not in result.raw_output
