import asyncio
from mcp_servers.common.base_server import BaseSecurityServer
from mcp_servers.common.redaction import redact_text


def test_redact_text_masks_common_secrets():
    s = "Authorization: Bearer abc.def.ghi\nCookie: session=secret\napi_key=TOPSECRET password=hunter2"
    r = redact_text(s)
    assert "abc.def.ghi" not in r
    assert "session=secret" not in r
    assert "TOPSECRET" not in r
    assert "hunter2" not in r
    assert "[REDACTED]" in r


def test_run_tool_redacts_stdout_stderr(monkeypatch):
    srv = BaseSecurityServer("t")

    async def fake_exec(*cmd, **kwargs):
        class P:
            returncode = 0
            async def communicate(self):
                return (b"Authorization: Bearer SECRET\nok", b"token=leak")
            async def wait(self):
                return 0
            def kill(self):
                return None
        return P()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    res = asyncio.run(srv.run_tool(["echo", "x"]))
    assert "SECRET" not in res["stdout"]
    assert "leak" not in res["stderr"]
    assert "[REDACTED]" in res["stdout"]
