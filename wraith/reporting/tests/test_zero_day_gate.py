from app.generator import zero_day_claim_error


def confirmed(**overrides):
    finding = {
        "status": "AI_VALIDATED",
        "poc_request": "GET /legacy/export?tenant_id=2",
        "poc_response": "200 tenant-2-data",
        "validation_stage": "IMPACT_CONFIRMED",
        "novelty_status": "NOVEL_CANDIDATE",
        "zero_day_status": "ZERO_DAY_CONFIRMED",
        "vendor_confirmed": True,
    }
    finding.update(overrides)
    return finding


def test_zero_day_claim_error_accepts_confirmed_and_cleared_finding():
    assert zero_day_claim_error(confirmed()) is None


def test_zero_day_claim_error_rejects_public_match():
    error = zero_day_claim_error(confirmed(novelty_status="PUBLIC_WRITEUP_MATCH"))
    assert "PUBLIC_WRITEUP_MATCH" in error


def test_zero_day_claim_error_rejects_unvalidated_finding():
    error = zero_day_claim_error(confirmed(poc_request=None, poc_response=None))
    assert "executed validation evidence" in error


def test_zero_day_claim_error_rejects_missing_confirmation():
    error = zero_day_claim_error(confirmed(vendor_confirmed=False))
    assert "vendor confirmation or an assigned CVE" in error


def test_findings_without_zero_day_claim_are_unaffected():
    assert zero_day_claim_error({"status": "AI_VALIDATED"}) is None
