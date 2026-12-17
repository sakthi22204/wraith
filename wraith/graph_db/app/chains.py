"""Graph-level finding-chain engine.

Links independently confirmed findings into higher-impact exploit chains.
A chain is CONFIRMED only when every link is deterministically confirmed
(carries executed validation evidence and a validated status). No chain is
emitted when any required link is missing or unconfirmed.
"""
from __future__ import annotations

import hashlib
from typing import Any, Dict, List, Optional, Sequence

from .schema import VALIDATED_STATUSES, require_validation_evidence

_CHAIN_RULES: List[Dict[str, Any]] = [
    {
        "id": "idor_auth_bypass_ato",
        "name": "IDOR/Auth Bypass to Account Takeover",
        "link_types": [
            {"name": "broken_access_control", "any_of": {"broken access control", "improper access control", "idor"}},
            {"name": "auth_bypass", "any_of": {"authentication bypass", "weak jwt handling", "jwt algorithm confusion", "missing rate limiting"}},
        ],
        "severity": "critical",
        "impact": "Chained broken access control and authentication weakness enables account takeover across user boundaries.",
        "remediation": "Enforce object-level authorization on every resource, harden authentication/session validation, and add regression tests for cross-account access.",
    },
    {
        "id": "ssrf_cloud_metadata",
        "name": "SSRF to Cloud Metadata Exposure",
        "link_types": [
            {"name": "ssrf", "any_of": {"server-side request forgery", "ssrf"}},
            {"name": "cloud_metadata_exposure", "any_of": {"information exposure", "sensitive data exposure", "path traversal", "local file inclusion", "cloud metadata exposure"},
             "evidence_any_of": ["169.254.169.254", "meta-data", "metadata", "iam/security-credentials", "accesskeyid", "computemetadata", "instance-id", "ami-id"]},
        ],
        "severity": "critical",
        "impact": "SSRF combined with cloud metadata exposure can disclose cloud credentials and enable environment compromise.",
        "remediation": "Block internal/metadata destinations, enforce egress allowlists, disable metadata endpoints where possible, and require IMDSv2/metadata hardening.",
    },
    {
        "id": "open_redirect_oauth_code_theft",
        "name": "Open Redirect to OAuth Code Theft",
        "link_types": [
            {"name": "open_redirect", "any_of": {"open redirect", "unvalidated redirect"}},
            {"name": "oauth_weakness", "any_of": {"oauth misconfiguration", "oauth", "weak jwt handling", "jwt algorithm confusion", "authentication bypass", "cross-site request forgery", "csrf"},
             "evidence_any_of": ["oauth", "authorize", "callback", "redirect_uri", "code=", "state=", "pkce", "id_token", "access_token"]},
        ],
        "severity": "critical",
        "impact": "Open redirect chained with OAuth/auth flow weakness can leak authorization codes or tokens, enabling account takeover.",
        "remediation": "Strictly allowlist redirect_uri/callback targets, enforce PKCE+state validation, bind codes to client/redirect, and reject untrusted redirects.",
    },
]

_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _norm(value: Any) -> str:
    return str(value or "").strip().lower()


def _status_value(finding: Dict[str, Any]) -> str:
    status = finding.get("status")
    if not isinstance(status, str):
        status = getattr(status, "value", None)
    return str(status or "")


def is_deterministically_confirmed(finding: Dict[str, Any]) -> bool:
    """True only for findings with a validated status and executed evidence."""
    status = _status_value(finding)
    if status not in VALIDATED_STATUSES:
        return False
    if require_validation_evidence(finding) is not None:
        return False
    stage = _norm(finding.get("validation_stage"))
    if stage in {"not_validated", "refuted", ""}:
        return False
    return True


def _evidence_blob(finding: Dict[str, Any]) -> str:
    parts = [
        finding.get("title"),
        finding.get("description"),
        finding.get("evidence"),
        finding.get("poc_request"),
        finding.get("poc_response"),
        finding.get("expected_result"),
        finding.get("actual_result"),
        finding.get("impact"),
    ]
    return "\n".join(str(p) for p in parts if p).lower()


def _matches_link(finding: Dict[str, Any], link: Dict[str, Any]) -> bool:
    vuln = _norm(finding.get("vuln_type"))
    any_of = {_norm(v) for v in link.get("any_of", set())}
    if vuln not in any_of:
        # allow subtype labels like "IDOR (read)" / "Open Redirect (GET)"
        if not any(v and v in vuln for v in any_of):
            return False
    markers = [_norm(m) for m in link.get("evidence_any_of", []) if _norm(m)]
    if markers:
        blob = _evidence_blob(finding)
        if not any(marker in blob for marker in markers):
            return False
    return True


def _finding_ref(finding: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "id": finding.get("id"),
        "title": finding.get("title"),
        "vuln_type": finding.get("vuln_type"),
        "severity": finding.get("severity"),
        "status": _status_value(finding),
        "validation_stage": finding.get("validation_stage"),
        "deterministically_confirmed": is_deterministically_confirmed(finding),
    }


def _chain_id(rule_id: str, finding_ids: Sequence[str]) -> str:
    seed = rule_id + ":" + ":".join(sorted(str(x) for x in finding_ids))
    return hashlib.sha256(seed.encode()).hexdigest()[:16]


def _max_severity(findings: Sequence[Dict[str, Any]]) -> str:
    best = "info"
    for finding in findings:
        sev = _norm(finding.get("severity")) or "info"
        if _SEVERITY_RANK.get(sev, 0) > _SEVERITY_RANK.get(best, 0):
            best = sev
    return best


def build_finding_chains(findings: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Build deterministic finding chains from confirmed findings.

    Only emits a chain when every required link is matched by a
    deterministically confirmed finding. Confirmation is never inferred.
    """
    confirmed = [f for f in findings if is_deterministically_confirmed(f)]
    chains: List[Dict[str, Any]] = []
    seen: set[str] = set()

    for rule in _CHAIN_RULES:
        matches_per_link: List[List[Dict[str, Any]]] = []
        ok = True
        for link in rule["link_types"]:
            matches = [f for f in confirmed if _matches_link(f, link)]
            if not matches:
                ok = False
                break
            matches_per_link.append(matches)
        if not ok:
            continue

        # Deterministic selection: strongest then stable id.
        selected: List[Dict[str, Any]] = []
        used_ids: set[str] = set()
        for link, matches in zip(rule["link_types"], matches_per_link):
            ranked = sorted(
                matches,
                key=lambda f: (
                    -_SEVERITY_RANK.get(_norm(f.get("severity")), 0),
                    0 if str(f.get("id")) not in used_ids else 1,
                    str(f.get("id") or ""),
                ),
            )
            chosen = None
            for cand in ranked:
                cid = str(cand.get("id") or "")
                if cid and cid in used_ids:
                    continue
                chosen = cand
                break
            if chosen is None:
                chosen = ranked[0]
            selected.append(chosen)
            cid = str(chosen.get("id") or "")
            if cid:
                used_ids.add(cid)

        finding_ids = [str(f.get("id")) for f in selected if f.get("id")]
        cid = _chain_id(rule["id"], finding_ids)
        if cid in seen:
            continue
        seen.add(cid)

        all_confirmed = all(is_deterministically_confirmed(f) for f in selected)
        status = "CONFIRMED" if all_confirmed and len(selected) == len(rule["link_types"]) else "UNCONFIRMED"
        base = _max_severity(selected)
        combined = rule["severity"] if status == "CONFIRMED" else base
        chains.append({
            "id": cid,
            "rule_id": rule["id"],
            "name": rule["name"],
            "status": status,
            "severity": combined,
            "base_max_severity": base,
            "impact": rule["impact"],
            "remediation": rule["remediation"],
            "finding_ids": finding_ids,
            "links": [
                {
                    "name": link["name"],
                    "matched_any_of": sorted(link.get("any_of", set())),
                    "finding": _finding_ref(finding),
                }
                for link, finding in zip(rule["link_types"], selected)
            ],
            "machine_decidable": True,
            "expected_result": "all linked findings are deterministically confirmed (validated status + executed validation evidence + non-refuted stage)",
            "actual_result": "all links confirmed" if status == "CONFIRMED" else "one or more links missing/unconfirmed",
        })

    return chains
