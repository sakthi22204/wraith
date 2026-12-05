import json
from mcp_servers.common.redaction import redact_text, redact_mapping
from mcp_servers.common.base_server import BaseSecurityServer


def test_log_like_text_redacts_bearer_and_cookie():
    s = "Authorization: Bearer abc.def.ghi Cookie: session=secret"
    out = redact_text(s)
    assert "abc.def.ghi" not in out
    assert "session=secret" not in out


def test_mapping_redacts_sensitive_keys_and_values():
    payload = {"headers": {"Authorization": "Bearer topsecret"}, "password": "pw", "nested": {"token": "x"}}
    out = redact_mapping(payload)
    dumped = json.dumps(out)
    assert "topsecret" not in dumped
    assert '"password":"pw"' not in dumped
    assert '"token":"x"' not in dumped


def test_base_server_error_shape_has_no_raw_secret():
    srv = BaseSecurityServer("t")
    r = srv._result(success=False, error="boom Authorization: Bearer SECRET")
    assert "SECRET" not in json.dumps(r)
