import asyncio
import base64
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread

import pytest

import mcp_servers.injection_harness_server as harness_mod

try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
except Exception:
    pytest.skip("cryptography not available", allow_module_level=True)


class MockInteractsh:
    def __init__(self):
        self.registrations = {}
        self.interactions = {}
        self.server = HTTPServer(("127.0.0.1", 0), self._handler())
        self.thread = Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self):
        return f"http://127.0.0.1:{self.server.server_port}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def push_encrypted(self, correlation_id, plaintext_obj):
        reg = self.registrations[correlation_id]
        pub = serialization.load_pem_public_key(base64.b64decode(reg["public-key"]))
        aes = os.urandom(32)
        iv = os.urandom(16)
        enc_key = base64.b64encode(pub.encrypt(aes, padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None))).decode()
        pt = json.dumps(plaintext_obj).encode()
        ct = Cipher(algorithms.AES(aes), modes.CFB(iv)).encryptor().update(pt)
        ct += Cipher(algorithms.AES(aes), modes.CFB(iv)).encryptor().finalize() if False else b""
        # simpler: one encryptor
        enc = Cipher(algorithms.AES(aes), modes.CFB(iv)).encryptor()
        ct = enc.update(pt) + enc.finalize()
        data = base64.b64encode(iv + ct).decode()
        self.interactions.setdefault(correlation_id, []).append({"aes_key": enc_key, "data": data})

    def _handler(self):
        outer = self
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                return
            def do_POST(self):
                ln = int(self.headers.get("Content-Length", "0") or "0")
                body = json.loads(self.rfile.read(ln) or b"{}")
                if self.path == "/register":
                    cid = body.get("correlation-id")
                    outer.registrations[cid] = body
                    self._json({"message": "registration successful"})
                elif self.path == "/deregister":
                    cid = body.get("correlation-id")
                    outer.registrations.pop(cid, None)
                    outer.interactions.pop(cid, None)
                    self._json({"message": "deregistered"})
                else:
                    self.send_response(404); self.end_headers()
            def do_GET(self):
                if self.path.startswith("/poll"):
                    from urllib.parse import urlparse, parse_qs
                    q = parse_qs(urlparse(self.path).query)
                    cid = (q.get("id") or [""])[0]
                    secret = (q.get("secret") or [""])[0]
                    reg = outer.registrations.get(cid)
                    if not reg or reg.get("secret-key") != secret:
                        self._json({"data": [], "extra": [], "aes_key": ""})
                        return
                    data = outer.interactions.pop(cid, [])
                    self._json({"data": data, "extra": [], "aes_key": ""})
                else:
                    self.send_response(404); self.end_headers()
            def _json(self, obj):
                raw = json.dumps(obj).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
        return H


@pytest.fixture
def mock_interactsh():
    s = MockInteractsh()
    try:
        yield s
    finally:
        s.close()


def test_interactsh_register_poll_decrypt_lifecycle(mock_interactsh, monkeypatch):
    monkeypatch.setattr(harness_mod, "settings", harness_mod.settings.__class__(
        REDIS_URL="",
        GATE_SECRET=getattr(harness_mod.settings, "GATE_SECRET", ""),
        DATABASE_URL=getattr(harness_mod.settings, "DATABASE_URL", ""),
        OOB_ENABLED=True,
        OOB_CALLBACK_HOST="127.0.0.1", OOB_CALLBACK_PORT=8091, OOB_DNS_PORT=0, OOB_MAX_WAIT_SECONDS=1.0,
        INTERACTSH_URL=mock_interactsh.url, INTERACTSH_SERVER_URL=mock_interactsh.url, INTERACTSH_AUTH_TOKEN="",
        INTERACTSH_DOMAIN="",
        SMTP_CAPTURE_HOST="127.0.0.1", SMTP_CAPTURE_PORT=0, SMTP_ALLOWED_RECIPIENT_DOMAINS=".invalid",
    ))
    harness_mod._oob_memory={}; harness_mod._oob_tokens={}; harness_mod._oob_expiry={}; harness_mod._interactsh_sessions={}

    # pre-create session so we can push encrypted event for its correlation id before poll
    async def run():
        # Patch wait to 0 by setting max wait small; we need to intercept session created in oob_probe.
        # Easier: monkeypatch _interactsh_new_session/register to capture.
        captured = {}
        real_new = harness_mod._interactsh_new_session
        real_reg = harness_mod._interactsh_register
        def cap_new(url, auth=''):
            s = real_new(url, auth)
            captured['session'] = s
            return s
        async def cap_reg(session):
            r = await real_reg(session)
            captured['registered'] = r
            # inject interaction after registration
            mock_interactsh.push_encrypted(r['correlation_id'], {"protocol":"http","raw-request":"GET /?token=secret HTTP/1.1","remote-address":"1.2.3.4"})
            return r
        monkeypatch.setattr(harness_mod, "_interactsh_new_session", cap_new)
        monkeypatch.setattr(harness_mod, "_interactsh_register", cap_reg)
        server = harness_mod.InjectionHarnessServer()
        res = await server.oob_probe(target_url="http://juice_shop/", oob_wait_seconds=0)
        return res, captured
    res, captured = asyncio.run(run())
    assert res["status"] == "ok"
    assert "interactsh" in res
    assert res["interactsh"]["correlation_id"]
    assert res["interactsh"]["lifecycle"] == "deregistered"
    assert any(i.get("type") == "http" for i in res["interactions"])
    assert "secret" not in json.dumps(res["interactions"]).lower() or "[REDACTED]" in json.dumps(res["interactions"])
    # deregistered on server
    assert captured["registered"]["correlation_id"] not in mock_interactsh.registrations
