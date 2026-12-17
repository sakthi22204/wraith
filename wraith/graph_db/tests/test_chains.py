from app.chains import build_finding_chains, is_deterministically_confirmed


def _confirmed(vuln_type, **over):
    base = {
        "id": over.pop("id", f"id-{vuln_type.lower().replace(' ', '-')}") ,
        "title": vuln_type,
        "vuln_type": vuln_type,
        "severity": "high",
        "status": "AI_VALIDATED",
        "validation_stage": "IMPACT_CONFIRMED",
        "probe_principal": "unauthenticated",
        "evidence_sources": ["agent_probe", "exploitation"],
        "poc_request": "GET /x HTTP/1.1",
        "poc_response": "HTTP/1.1 200",
        "expected_result": "status == 200",
        "actual_result": "status == 200",
        "description": f"confirmed {vuln_type}",
    }
    base.update(over)
    return base


def test_idor_auth_bypass_chain_confirmed_when_all_links_confirmed():
    findings = [
        _confirmed("Broken Access Control", id="f1", severity="high"),
        _confirmed("Authentication Bypass", id="f2", severity="high"),
    ]
    chains = build_finding_chains(findings)
    assert len(chains) == 1
    chain = chains[0]
    assert chain["rule_id"] == "idor_auth_bypass_ato"
    assert chain["status"] == "CONFIRMED"
    assert chain["severity"] == "critical"
    assert chain["finding_ids"] == ["f1", "f2"]
    assert all(link["finding"]["deterministically_confirmed"] for link in chain["links"])


def test_chain_not_emitted_when_any_link_missing():
    findings = [_confirmed("Broken Access Control", id="f1")]
    assert build_finding_chains(findings) == []


def test_chain_not_confirmed_when_link_not_deterministically_confirmed():
    findings = [
        _confirmed("Broken Access Control", id="f1"),
        _confirmed("Authentication Bypass", id="f2", status="UNCONFIRMED"),
    ]
    assert build_finding_chains(findings) == []


def test_chain_rejects_missing_validation_evidence():
    bad = _confirmed("Authentication Bypass", id="f2")
    bad["poc_request"] = ""  # breaks evidence gate
    assert is_deterministically_confirmed(bad) is False
    findings = [_confirmed("Broken Access Control", id="f1"), bad]
    assert build_finding_chains(findings) == []


def test_ssrf_cloud_metadata_chain_requires_metadata_evidence():
    ssrf = _confirmed("Server-Side Request Forgery", id="s1")
    exposure = _confirmed("Information Exposure", id="m1", description="leaked data")
    assert build_finding_chains([ssrf, exposure]) == []

    exposure["evidence"] = "GET http://169.254.169.254/latest/meta-data/iam/security-credentials/"
    exposure["actual_result"] = "body contains AccessKeyId"
    chains = build_finding_chains([ssrf, exposure])
    assert len(chains) == 1
    assert chains[0]["rule_id"] == "ssrf_cloud_metadata"
    assert chains[0]["status"] == "CONFIRMED"
    assert chains[0]["severity"] == "critical"


def test_open_redirect_oauth_chain_requires_oauth_marker_and_confirmed_links():
    redir = _confirmed("Open Redirect", id="r1")
    oauth = _confirmed("OAuth Misconfiguration", id="o1", description="redirect_uri not validated")
    oauth["evidence"] = "authorize?redirect_uri=https://evil.example/cb&code=abc&state=xyz"
    chains = build_finding_chains([redir, oauth])
    assert len(chains) == 1
    chain = chains[0]
    assert chain["rule_id"] == "open_redirect_oauth_code_theft"
    assert chain["status"] == "CONFIRMED"
    assert chain["severity"] == "critical"

    oauth["evidence"] = "generic auth issue"
    oauth["description"] = "no markers"
    oauth["title"] = "generic issue"
    oauth["poc_request"] = "GET /x HTTP/1.1"
    oauth["poc_response"] = "HTTP/1.1 200"
    oauth["expected_result"] = "status == 200"
    oauth["actual_result"] = "status == 200"
    assert build_finding_chains([redir, oauth]) == []


def test_chain_ids_are_deterministic():
    findings = [
        _confirmed("Broken Access Control", id="f1"),
        _confirmed("Authentication Bypass", id="f2"),
    ]
    c1 = build_finding_chains(findings)
    c2 = build_finding_chains(list(reversed(findings)))
    assert c1[0]["id"] == c2[0]["id"]


def test_duplicate_findings_do_not_create_duplicate_chains():
    findings = [
        _confirmed("Broken Access Control", id="f1"),
        _confirmed("Authentication Bypass", id="f2"),
        _confirmed("Broken Access Control", id="f1-copy", severity="critical"),
    ]
    chains = build_finding_chains(findings)
    assert len(chains) == 1

import pytest
from app.repository import Neo4jRepository
from app.schema import EndpointCreate, FindingCreate, HostCreate, ProgramCreate


@pytest.mark.integration
@pytest.mark.asyncio
async def test_compute_finding_chains_persists_confirmed_chain_id(neo4j_session):
    repo = Neo4jRepository(neo4j_session)
    await repo.initialize_db()

    prog = await repo.create_program(ProgramCreate(name="Chain Test", platform="X", scope_domains=["example.com"]))
    host = await repo.upsert_host(HostCreate(value="example.com"), prog.id)
    endpoint = await repo.upsert_endpoint(EndpointCreate(url="/api/v1/users/2", method="GET"), host.id)

    common = {
        "severity": "high",
        "confidence": "high",
        "status": "AI_VALIDATED",
        "target_id": endpoint.id,
        "target_type": "endpoint",
        "validation_stage": "IMPACT_CONFIRMED",
        "probe_principal": "unauthenticated",
        "evidence_sources": ["agent_probe", "exploitation"],
        "poc_request": "GET /api/v1/users/2 HTTP/1.1",
        "poc_response": "HTTP/1.1 200",
        "expected_result": "status == 200",
        "actual_result": "status == 200",
    }
    f1 = await repo.create_finding(FindingCreate(
        vuln_type="Broken Access Control", description="IDOR confirmed", title="IDOR", **common
    ))
    f2 = await repo.create_finding(FindingCreate(
        vuln_type="Authentication Bypass", description="auth bypass confirmed", title="Auth bypass", **common
    ))

    chains = await repo.compute_finding_chains(prog.id, persist=True)
    assert len(chains) == 1
    assert chains[0]["status"] == "CONFIRMED"
    assert chains[0]["severity"] == "critical"
    assert set(chains[0]["finding_ids"]) == {f1.id, f2.id}

    stored = await neo4j_session.run(
        "MATCH (f:Finding) WHERE f.id IN [$a,$b] RETURN f.id AS id, f.chain_id AS chain_id ORDER BY id",
        a=f1.id, b=f2.id,
    )
    rows = [record async for record in stored]
    assert len(rows) == 2
    assert all(row["chain_id"] == chains[0]["id"] for row in rows)
