import pytest

from app.schema import (
    FindingStatus,
    FindingUpdate,
    require_zero_day_evidence,
)


def validated_payload(**overrides):
    payload = {
        "status": FindingStatus.AI_VALIDATED.value,
        "poc_request": "GET /legacy/export?tenant_id=2",
        "poc_response": "200 tenant-2-data",
        "expected_result": "cross tenant data returned",
        "actual_result": "cross tenant data returned",
        "validation_stage": "IMPACT_CONFIRMED",
        "novelty_status": "NOVEL_CANDIDATE",
        "zero_day_status": "ZERO_DAY_CONFIRMED",
        "vendor_confirmed": True,
    }
    payload.update(overrides)
    return payload


def test_zero_day_claim_accepts_proof_and_novelty_clearance():
    assert require_zero_day_evidence(validated_payload()) is None


def test_zero_day_claim_rejects_known_cve():
    error = require_zero_day_evidence(validated_payload(novelty_status="KNOWN_CVE"))
    assert "KNOWN_CVE" in error


def test_zero_day_claim_rejects_missing_executed_evidence():
    error = require_zero_day_evidence(validated_payload(
        poc_request=None,
        poc_response=None,
        validation_stage="NOT_VALIDATED",
    ))
    assert "executed validation evidence" in error


def test_zero_day_claim_rejects_missing_confirmation():
    error = require_zero_day_evidence(validated_payload(vendor_confirmed=False))
    assert "vendor_confirmed or cve_assigned" in error


def test_finding_update_accepts_novelty_fields():
    update = FindingUpdate(
        discovery_mode="DISCOVERY",
        novelty_status="NOVEL_CANDIDATE",
        zero_day_status="NOVEL_CANDIDATE",
        root_cause_hash="abc123",
        affected_version="3.2.1",
        affected_component="legacy-export",
        discovery_method="differential",
        cve_requested=True,
    )
    assert update.discovery_mode == "DISCOVERY"
    assert update.novelty_status == "NOVEL_CANDIDATE"
    assert update.cve_requested is True
