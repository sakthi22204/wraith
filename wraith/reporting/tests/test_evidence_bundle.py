import pytest
from unittest.mock import AsyncMock, patch

from app.generator import (
    _build_poc_script,
    _build_replay_curl,
    _build_repro_steps,
    _build_video_capture_script,
    generator,
)
from app.profiles import evidence_gaps, is_submittable


def _finding(**overrides):
    base = {
        "id": "f1",
        "title": "SQLi on search",
        "vuln_type": "sqli",
        "severity": "high",
        "confidence": "0.9",
        "status": "AI_VALIDATED",
        "description": "SQL injection in search",
        "discovered_at": "2023-01-01T12:00:00Z",
        "target_id": "t1",
        "validation_stage": "IMPACT_CONFIRMED",
        "poc_request": "GET /rest/products/search?q='))-- HTTP/1.1\nHost: juice.test\nCookie: session=[REDACTED]\n\n",
        "poc_response": "HTTP/1.1 200 OK\n\n{\"data\":[]}",
        "expected_result": "query changes",
        "actual_result": "query changed",
        "evidence": "captured",
    }
    base.update(overrides)
    return base


def test_replay_curl_built_from_captured_request():
    curl = _build_replay_curl(
        "POST /api/login HTTP/1.1\nHost: target.test\nContent-Type: application/json\nX-Test: 1\n\n{\"a\":1}"
    )
    assert curl.startswith("curl -i -sS -X POST ")
    assert "http://target.test/api/login" in curl
    assert "-H 'Content-Type: application/json'" in curl
    assert "-H 'X-Test: 1'" in curl
    assert "--data-binary '{\"a\":1}'" in curl
    assert "Host:" not in curl


def test_repro_steps_are_ordered_and_include_curl():
    steps = _build_repro_steps(
        {"affected_asset": "target.test", "expected_result": "403", "actual_result": "200"},
        "curl -i -sS -X GET 'https://target.test/x'",
    )
    assert steps[0].startswith("Target the affected asset")
    assert any("Replay the captured request: curl" in s for s in steps)
    assert any(s.startswith("Confirm the expected result") for s in steps)
    assert any(s.startswith("Confirm the actual result") for s in steps)
    assert steps[-1].startswith("Save the full HTTP request/response")


def test_poc_and_video_scripts_generated():
    poc = _build_poc_script({"title": "X", "expected_result": "blocked"}, "curl -i -sS 'https://t/x'")
    video = _build_video_capture_script({"title": "X"}, poc, "curl -i -sS 'https://t/x'")
    assert poc.startswith("#!/usr/bin/env bash")
    assert "curl -i -sS 'https://t/x'" in poc
    assert "Expected:" in poc
    assert video.startswith("#!/usr/bin/env bash")
    assert "asciinema" in video
    assert "ffmpeg" in video
    assert "poc_repro.sh" in video


def test_missing_repro_evidence_marks_not_submittable():
    gaps = evidence_gaps({
        "validation_state": "CONFIRMED",
        "poc_request": "GET / HTTP/1.1",
        "poc_response": "HTTP/1.1 200",
        "expected_result": "x",
        "actual_result": "y",
    })
    assert "no replayable curl command" in gaps
    assert "no ordered reproduction steps" in gaps
    assert "no PoC script" in gaps
    assert "no video capture script" in gaps
    assert not is_submittable({
        "validation_state": "CONFIRMED",
        "poc_request": "GET / HTTP/1.1",
        "poc_response": "HTTP/1.1 200",
        "expected_result": "x",
        "actual_result": "y",
    })


@pytest.mark.asyncio
async def test_generator_populates_repro_bundle_and_submittability():
    finding = _finding()
    with patch("app.generator.graph_db_client", new_callable=AsyncMock) as mock_graph, \
         patch("app.generator.audit_client", new_callable=AsyncMock) as mock_audit:
        mock_graph.get_target_details.return_value = {
            "id": "t1", "labels": ["Endpoint"],
            "properties": {"url": "http://juice.test/rest/products/search"},
            "host": "juice.test",
        }
        mock_graph.get_discovering_tool.return_value = {"name": "sqlmap"}
        mock_graph.get_program.return_value = {"name": "Test Program"}
        mock_audit.get_audit_entries.return_value = []

        report = await generator.generate_finding_report("p1", finding)

    assert report.replay_curl is not None
    assert "curl -i -sS -X GET" in report.replay_curl
    assert "/rest/products/search" in report.replay_curl
    assert report.repro_steps
    assert report.repro_steps[0].startswith("Target the affected asset")
    assert report.poc_script and report.poc_script.startswith("#!/usr/bin/env bash")
    assert report.video_capture_script and "asciinema" in report.video_capture_script
    assert report.submittable is True
    assert report.evidence_gaps == []
