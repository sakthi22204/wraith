import json

from app.tools.dnsx import DnsxTool
from app.takeover import evaluate_takeover, fingerprint_provider, reset_rate_limits


def test_fingerprint_known_provider():
    p = fingerprint_provider("foo.github.io")
    assert p["provider"] == "GitHub Pages"
    assert fingerprint_provider("bar.example.com") is None


def test_evaluate_takeover_nxdomain_signal():
    reset_rate_limits()
    cand = evaluate_takeover(
        host="dangling.example.com",
        cname="orphaned-app.herokuapp.com",
        status="NXDOMAIN",
        has_a_records=False,
    )
    assert cand is not None
    assert cand["provider"] == "Heroku"
    assert cand["evidence"]["dangling"] is True
    assert cand["evidence"]["reason"] == "dns-nxdomain"
    assert "expected_result" in cand["evidence"]
    assert "NXDOMAIN" in cand["evidence"]["expected_result"]


def test_evaluate_takeover_resolves_not_dangling(monkeypatch):
    reset_rate_limits()
    monkeypatch.setattr("app.takeover.resolve_nxdomain", lambda name: False)
    cand = evaluate_takeover(
        host="live.example.com",
        cname="myapp.github.io",
        status="NOERROR",
        has_a_records=True,
    )
    assert cand is None


def test_evaluate_takeover_confirmed_by_resolution(monkeypatch):
    reset_rate_limits()
    monkeypatch.setattr("app.takeover.resolve_nxdomain", lambda name: True)
    cand = evaluate_takeover(
        host="dangling.example.com",
        cname="missing.surgesh.sh.surge.sh",
        status="NOERROR",
        has_a_records=False,
    )
    # suffix matches surge.sh
    assert cand is not None
    assert cand["provider_slug"] == "surge"
    assert cand["evidence"]["reason"] == "cname-target-nxdomain"


def test_evaluate_takeover_unknown_provider_ignored():
    reset_rate_limits()
    assert evaluate_takeover("a.example.com", "b.unknown-provider.invalid", status="NXDOMAIN") is None


def test_evaluate_takeover_rate_limited_inconclusive(monkeypatch):
    reset_rate_limits()
    monkeypatch.setattr("app.takeover.resolve_nxdomain", lambda name: None)
    cand = evaluate_takeover(
        host="edge.example.com",
        cname="foo.vercel-dns.com",
        status="NOERROR",
        has_a_records=False,
    )
    # no explicit NXDOMAIN and resolution inconclusive => no candidate (no false positive)
    assert cand is None


def test_dnsx_parser_emits_takeover_candidate(monkeypatch):
    reset_rate_limits()
    # Avoid real DNS
    monkeypatch.setattr("app.takeover.resolve_nxdomain", lambda name: True)
    import app.tools.dnsx as dnsx_mod
    monkeypatch.setattr(dnsx_mod, "settings", type("S", (), {"RECON_TAKEOVER_CHECKS": True})())
    tool = DnsxTool()
    output = json.dumps({
        "host": "blog.example.com",
        "cname": ["blog.example.com.github.io"],
        "a": [],
        "status_code": "NOERROR",
    })
    res = tool.parse_output(output, "example.com")
    assert any(h.value == "blog.example.com" for h in res.hosts)
    assert len(res.findings) == 1
    f = res.findings[0]
    assert f.vuln_type == "Subdomain Takeover"
    assert f.host == "blog.example.com"
    assert f.template_id == "dangling-cname-github-pages"
    evidence = json.loads(f.evidence)
    assert evidence["dangling"] is True
    assert evidence["provider"] == "GitHub Pages"
    assert evidence["decidable"] is True
    assert "expected_result" in evidence
    assert "NXDOMAIN" in evidence["expected_result"]
    assert any("takeover-candidate" in n for n in res.notes)
    # no raw secrets etc; evidence is deterministic JSON
    assert "github.io" in f.description.lower() or "github" in f.description.lower()


def test_dnsx_parser_no_candidate_when_resolves(monkeypatch):
    reset_rate_limits()
    monkeypatch.setattr("app.takeover.resolve_nxdomain", lambda name: False)
    import app.tools.dnsx as dnsx_mod
    monkeypatch.setattr(dnsx_mod, "settings", type("S", (), {"RECON_TAKEOVER_CHECKS": True})())
    tool = DnsxTool()
    output = json.dumps({
        "host": "www.example.com",
        "cname": ["myapp.herokuapp.com"],
        "a": ["1.2.3.4"],
        "status_code": "NOERROR",
    })
    res = tool.parse_output(output, "example.com")
    assert res.findings == []
    assert any(h.value == "www.example.com" for h in res.hosts)


def test_dnsx_parser_rate_limit_prevents_resolution_spam(monkeypatch):
    reset_rate_limits()
    calls = {"n": 0}
    import socket

    def fake_getaddrinfo(name, *_args, **_kwargs):
        calls["n"] += 1
        raise socket.gaierror(-2, "Name or service not known")

    monkeypatch.setattr("app.takeover.socket.getaddrinfo", fake_getaddrinfo)
    import app.tools.dnsx as dnsx_mod
    monkeypatch.setattr(dnsx_mod, "settings", type("S", (), {"RECON_TAKEOVER_CHECKS": True})())
    tool = DnsxTool()
    # 5 different hosts pointing to same provider cname; rate limit is per cname target (3/60s)
    lines = []
    for i in range(5):
        lines.append(json.dumps({"host": f"h{i}.example.com", "cname": ["x.github.io"], "a": [], "status_code": "NOERROR"}))
    res = tool.parse_output("\n".join(lines), "example.com")
    # rate limiter should have limited actual DNS resolutions
    assert calls["n"] == 3
    # only those within rate limit produce candidates
    assert len(res.findings) == 3

def test_dnsx_default_command_byte_identical():
    # Default must remain byte-identical (no takeover mode) per invariant.
    from app.config import Settings
    tool = DnsxTool()
    assert tool.get_command("example.com") == ["-d", "example.com", "-resp-only", "-json"]


def test_dnsx_takeover_command_opt_in(monkeypatch):
    import app.tools.dnsx as dnsx_mod
    class S:
        RECON_TAKEOVER_CHECKS = True
    monkeypatch.setattr(dnsx_mod, "settings", S())
    tool = DnsxTool()
    assert tool.get_command("example.com") == ["-d", "example.com", "-json", "-recon", "-a", "-aaaa", "-cname", "-rcode", "noerror,nxdomain,servfail,refused"]


import pytest


@pytest.mark.integration
def test_resolve_nxdomain_real_invalid_tld():
    # .invalid is reserved (RFC 2606); resolver should report NXDOMAIN/no-such-host.
    reset_rate_limits()
    from app.takeover import resolve_nxdomain
    res = resolve_nxdomain("this-subdomain-should-not-exist-wraith-takeover-test.invalid")
    # Some environments may return None on restrictive resolvers; accept True/False but prefer NXDOMAIN.
    assert res in (True, False, None)
    if res is not None:
        # reserved invalid TLD should not resolve to a real host
        assert res is True

