# Slice A Audit DB Decision (b)

Date: 2026-05-13
Decision: **(b) Confirmed by operator**

## Scope
- Table: `wraith_audit.audit_log`
- Concern: possible historical secret leakage in audit rows before forward redaction hardening.

## Decision
- Leave historical `wraith_audit.audit_log` rows **as-is**.
- Apply **forward-only** protection: new writes/redaction controls prevent future secret leakage.
- No destructive scrub/apply performed.

## Evidence
- Dry-run scan: `scanned=1832, changed_rows=0`
- Report artifact: `/tmp/audit_log_scrub_report.json`
- Script: `scripts/scrub_audit_db_secrets.py` (dry-run used; no apply)

## Residual Risk
- Historical secrets, if any existed prior to hardening, remain in audit DB rows.
- Accepted by explicit operator decision (b). Any future scrub requires separate explicit approval and migration/immutability trigger handling.
