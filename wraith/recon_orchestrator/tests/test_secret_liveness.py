import json

import httpx

from app.secret_liveness import (
    grade_api_key_ping,
    grade_aws_sts,
    grade_jwt_weak_secret,
    grade_secret,
    grade_trufflehog_payload,
    reset_rate_limits,
)
from app.tools.secretfinder import SecretfinderTool
from app.tools.trufflehog import TrufflehogTool


def _jwt(secret: str, alg: str = "HS256", kid: str | None = None) -> str:
    import base64, hashlib, hmac, json as _json
    header = {"alg": alg, "typ": "JWT"}
    if kid:
        header["kid"] = kid
    payload = {"sub": "1", "admin": True}
    def b64(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode()
    hb = b64(_json.dumps(header, separators=(",", ":")).encode())
    pb = b64(_json.dumps(payload, separators=(",", ":")).encode())
    signing = f"{hb}.{pb}".encode()
    digest = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}[alg]
    sig = b64(hmac.new(secret.encode(), signing, digest).digest())
    return f"{hb}.{pb}.{sig}"


def test_jwt_weak_secret_confirmed_redacts_secret():
    reset_rate_limits()
    token = _jwt("secret")
    res = grade_jwt_weak_secret(token)
    assert res["status"] == "CONFIRMED"
    assert res["provider"] == "jwt"
    assert res["live"] is True
    dumped = json.dumps(res)
    assert token not in dumped
    assert res["secret"] != token
    # evidence marks weakness but must not expose the signing secret value
    assert res["evidence"]["weak_secret"] is True
    assert "weak_secret_value" not in dumped


def test_jwt_unknown_secret_inconclusive():
    reset_rate_limits()
    token = _jwt("not-in-list-correct-horse-battery-staple")
    res = grade_jwt_weak_secret(token)
    assert res["status"] == "INCONCLUSIVE"
    assert res["live"] is False
    assert token not in json.dumps(res)


def test_jwt_non_hs_alg_inconclusive():
    reset_rate_limits()
    # RS256-shaped token (signature not meaningful here) should not be "confirmed"
    token = _jwt("secret", alg="HS256").rsplit(".", 1)[0] + ".sig"
    # Make header RS256
    import base64, json as _json
    h = base64.urlsafe_b64encode(_json.dumps({"alg":"RS256","typ":"JWT"}).encode()).rstrip(b"=").decode()
    rs_token = h + "." + token.split(".",2)[1] + ".c2ln"
    res = grade_jwt_weak_secret(rs_token)
    assert res["status"] == "INCONCLUSIVE"
    assert "not validated" in res["reason"]


def test_aws_sts_confirmed_live_redacts_secret():
    reset_rate_limits()
    seen = {}

    def handler(request: httpx.Request):
        seen["auth"] = request.headers.get("authorization")
        seen["body"] = request.content.decode()
        return httpx.Response(200, text="<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>arn:aws:iam::123456789012:user/test</Arn><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>")

    transport = httpx.MockTransport(handler)
    res = grade_aws_sts("AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", transport=transport)
    assert res["status"] == "CONFIRMED"
    assert res["provider"] == "aws_sts"
    assert res["evidence"]["account"] == "123456789012"
    assert "GetCallerIdentity" in seen["body"]
    dumped = json.dumps(res)
    assert "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" not in dumped
    assert "AKIAIOSFODNN7EXAMPLE" not in dumped or res["secret"] != "AKIAIOSFODNN7EXAMPLE"


def test_aws_sts_rejected_is_inconclusive():
    reset_rate_limits()
    def handler(request: httpx.Request):
        return httpx.Response(403, text="<ErrorResponse><Error><Code>InvalidClientTokenId</Code></Error></ErrorResponse>")
    res = grade_aws_sts("AKIAIOSFODNN7EXAMPLE", "wrongsecretwrongsecretwrongsecretwrongs", transport=httpx.MockTransport(handler))
    assert res["status"] == "INCONCLUSIVE"
    assert "rejected" in res["reason"]


def test_aws_sts_rate_limit_enforced():
    reset_rate_limits()
    calls = {"n": 0}
    def handler(request: httpx.Request):
        calls["n"] += 1
        return httpx.Response(200, text="<GetCallerIdentityResult><Arn>arn:aws:iam::1:user/x</Arn><Account>1</Account></GetCallerIdentityResult>")
    transport = httpx.MockTransport(handler)
    r1 = grade_aws_sts("AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", transport=transport)
    r2 = grade_aws_sts("AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", transport=transport)
    r3 = grade_aws_sts("AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", transport=transport)
    assert r1["status"] == "CONFIRMED"
    assert r2["status"] == "CONFIRMED"
    assert r3["status"] == "INCONCLUSIVE"
    assert "rate limit" in r3["reason"].lower()
    assert calls["n"] == 2  # third never hit network


def test_api_key_ping_confirmed_and_redacted():
    reset_rate_limits()
    seen = {}
    def handler(request: httpx.Request):
        seen["auth"] = request.headers.get("x-api-key")
        return httpx.Response(200, json={"ok": True})
    res = grade_api_key_ping("https://api.example.test/v1/ping", "supersecretapikey", header_name="X-API-Key", transport=httpx.MockTransport(handler))
    assert res["status"] == "CONFIRMED"
    assert seen["auth"] == "supersecretapikey"  # sent to service, but...
    assert "supersecretapikey" not in json.dumps(res)  # not in evidence


def test_api_key_ping_rejected_inconclusive():
    reset_rate_limits()
    def handler(request: httpx.Request):
        return httpx.Response(401, json={"error": "unauthorized"})
    res = grade_api_key_ping("https://api.example.test/v1/ping", "badkey", transport=httpx.MockTransport(handler))
    assert res["status"] == "INCONCLUSIVE"
    assert "rejected" in res["reason"]


def test_grade_secret_dispatches_jwt():
    reset_rate_limits()
    res = grade_secret("JWT", _jwt("secret"))
    assert res["status"] == "CONFIRMED"
    assert res["provider"] == "jwt"


def test_trufflehog_payload_grades_without_leaking_raw():
    reset_rate_limits()
    payload = {"DetectorName": "JWT", "Raw": _jwt("secret"), "Verified": False}
    res = grade_trufflehog_payload(payload)
    assert res["status"] == "CONFIRMED"
    dumped = json.dumps(res)
    assert payload["Raw"] not in dumped
    assert "secret" not in dumped.lower().split("weak")[0]  # no raw token; "weak_secret" flag is ok


def test_trufflehog_tool_reports_liveness_redacted():
    reset_rate_limits()
    secret = _jwt("secret")
    tool = TrufflehogTool()
    out = tool.parse_output(
        '{"SourceMetadata":{"Data":{"Git":{"repository":"r","file":"c.py"}}},'
        '"DetectorName":"JWT","Verified":false,"Raw":"' + secret + '"}',
        "example.com")
    joined = "\n".join(out.notes)
    assert "liveness" in joined
    assert "CONFIRMED" in joined
    assert secret not in joined
    assert "raw secret values were not recorded" in joined.lower() or "raw secret" in joined.lower()


def test_secretfinder_reports_inconclusive_without_value():
    tool = SecretfinderTool()
    out = tool.parse_output("[ + ] URL: http://t.test/static/app.js\ngoogle_api\t->\tAIzaSyBqK7mN2pL4xR8vT1yU3wZ5aC6dE9fG0h\n", "t.test")
    joined = "\n".join(out.notes)
    assert "liveness" in joined
    assert "INCONCLUSIVE" in joined
    assert "AIzaSyBqK7mN2pL4xR8vT1yU3wZ5aC6dE9fG0h" not in joined

import pytest
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer


@pytest.mark.integration
def test_api_key_ping_local_integration_redacted():
    reset_rate_limits()
    seen = {}

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            seen["auth"] = self.headers.get("X-API-Key")
            body = b'{"ok":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, fmt, *args):
            return

    srv = HTTPServer(("127.0.0.1", 0), H)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.handle_request, daemon=True)
    th.start()
    try:
        res = grade_api_key_ping(f"http://127.0.0.1:{port}/ping", "supersecretapikey", header_name="X-API-Key")
    finally:
        srv.server_close()
    assert res["status"] == "CONFIRMED"
    assert seen["auth"] == "supersecretapikey"
    assert "supersecretapikey" not in json.dumps(res)
