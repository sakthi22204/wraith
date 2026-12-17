"""Deterministic subdomain-takeover candidate detection (recon-side).

Signals are machine-decidable only:
- observed CNAME points to a known provider fingerprint, and
- DNS resolution for the CNAME target is NXDOMAIN / no-such-host (dangling), or
  the observed DNS response indicates NXDOMAIN.

This module emits a *candidate* finding (UNCONFIRMED) with a decidable
expected_result for downstream validation. It never claims takeover without the
dangling signal.
"""
from __future__ import annotations

import socket
import time
from typing import Dict, List, Optional

# Known provider fingerprints (CNAME suffix -> provider metadata).
# Fingerprints are conservative suffix matches; "dangling" is still gated on
# NXDOMAIN/no-answer evidence.
PROVIDERS: List[Dict[str, str]] = [
    {"provider": "GitHub Pages", "slug": "github-pages", "suffix": "github.io"},
    {"provider": "Fastly", "slug": "fastly", "suffix": "fastly.net"},
    {"provider": "Heroku", "slug": "heroku", "suffix": "herokuapp.com"},
    {"provider": "Pantheon", "slug": "pantheon", "suffix": "pantheonsite.io"},
    {"provider": "Zendesk", "slug": "zendesk", "suffix": "zendesk.com"},
    {"provider": "Shopify", "slug": "shopify", "suffix": "myshopify.com"},
    {"provider": "Tumblr", "slug": "tumblr", "suffix": "domains.tumblr.com"},
    {"provider": "WordPress.com", "slug": "wordpress", "suffix": "wordpress.com"},
    {"provider": "Surge.sh", "slug": "surge", "suffix": "surge.sh"},
    {"provider": "Bitbucket", "slug": "bitbucket", "suffix": "bitbucket.io"},
    {"provider": "Azure", "slug": "azure", "suffix": "azurewebsites.net"},
    {"provider": "Azure CloudApp", "slug": "azure-cloudapp", "suffix": "cloudapp.net"},
    {"provider": "Azure Traffic Manager", "slug": "azure-trafficmanager", "suffix": "trafficmanager.net"},
    {"provider": "Amazon S3", "slug": "aws-s3", "suffix": "s3.amazonaws.com"},
    {"provider": "AWS Elastic Beanstalk", "slug": "aws-elasticbeanstalk", "suffix": "elasticbeanstalk.com"},
    {"provider": "CloudFront", "slug": "aws-cloudfront", "suffix": "cloudfront.net"},
    {"provider": "Vercel", "slug": "vercel", "suffix": "vercel-dns.com"},
    {"provider": "Vercel", "slug": "vercel", "suffix": "vercel.app"},
    {"provider": "Netlify", "slug": "netlify", "suffix": "netlify.app"},
    {"provider": "Netlify", "slug": "netlify", "suffix": "netlify.com"},
    {"provider": "Readme.io", "slug": "readme", "suffix": "readme.io"},
    {"provider": "Ghost", "slug": "ghost", "suffix": "ghost.io"},
    {"provider": "Help Scout", "slug": "helpscout", "suffix": "helpscoutdocs.com"},
    {"provider": "Cargo Collective", "slug": "cargo", "suffix": "cargocollective.com"},
    {"provider": "UserVoice", "slug": "uservoice", "suffix": "uservoice.com"},
    {"provider": "SmugMug", "slug": "smugmug", "suffix": "domains.smugmug.com"},
    {"provider": "Strikingly", "slug": "strikingly", "suffix": "s.strikinglydns.com"},
    {"provider": "Acquia", "slug": "acquia", "suffix": "acquia-test.co"},
    {"provider": "Fly.io", "slug": "fly", "suffix": "fly.dev"},
]

_NXDOMAIN_MARKERS = ("NXDOMAIN", "NAMEERROR", "NODATA", "NOERROR_NODATA")

# Simple in-process rate limit: max checks per CNAME target per window.
_RATE: Dict[str, List[float]] = {}
_RATE_LIMIT = 3
_RATE_WINDOW_S = 60.0


def _rate_limited(key: str) -> bool:
    now = time.monotonic()
    bucket = [t for t in _RATE.get(key, []) if now - t < _RATE_WINDOW_S]
    if len(bucket) >= _RATE_LIMIT:
        _RATE[key] = bucket
        return True
    bucket.append(now)
    _RATE[key] = bucket
    return False


def reset_rate_limits() -> None:
    _RATE.clear()


def fingerprint_provider(cname: str) -> Optional[Dict[str, str]]:
    c = (cname or "").lower().rstrip(".")
    for p in PROVIDERS:
        suffix = p["suffix"]
        if c == suffix or c.endswith("." + suffix):
            return p
    return None


def resolve_nxdomain(name: str) -> Optional[bool]:
    """Return True if name is NXDOMAIN/no-such-host, False if resolves, None if inconclusive.

    Rate-limited per name. Uses stdlib DNS resolution only.
    """
    key = (name or "").lower().rstrip(".")
    if not key:
        return None
    if _rate_limited(f"dns:{key}"):
        return None
    try:
        socket.getaddrinfo(key, None)
        return False
    except socket.gaierror as e:
        # NXDOMAIN / name-not-known are deterministic dangling signals.
        # EAI_NODATA / "no address" can be ambiguous (host exists, no A/AAAA),
        # so treat as inconclusive unless explicit NXDOMAIN was already seen.
        msg = str(e).lower()
        code = getattr(e, "errno", None)
        nxdomain_codes = {-2, 8, 11001}  # EAI_NONAME / Name or service not known / WSAHOST_NOT_FOUND
        nodata_codes = {-5, 11004}      # EAI_NODATA / WSANO_DATA (ambiguous)
        if code in nodata_codes or ("no address" in msg and "not known" not in msg and "nxdomain" not in msg):
            return None
        if code in nxdomain_codes or "not known" in msg or "nxdomain" in msg or "name or service not known" in msg:
            return True
        return None
    except Exception:
        return None


def evaluate_takeover(
    host: str,
    cname: str,
    status: str = "",
    cname_status: str = "",
    has_a_records: bool = False,
) -> Optional[Dict[str, object]]:
    provider = fingerprint_provider(cname)
    if not provider:
        return None

    status_u = (status or "").upper()
    cname_status_u = (cname_status or "").upper()
    dangling = False
    reason = ""

    # Explicit NXDOMAIN from dnsx is a strong deterministic signal.
    if status_u in ("NXDOMAIN",) or cname_status_u in ("NXDOMAIN",):
        dangling = True
        reason = "dns-nxdomain"
    elif status_u in ("SERVFAIL", "REFUSED"):
        # Not deterministic enough to claim dangling takeover.
        dangling = False

    # If no explicit NXDOMAIN, confirm via a bounded stdlib resolution check.
    if not dangling:
        nxdomain = resolve_nxdomain(cname)
        if nxdomain is True:
            dangling = True
            reason = "cname-target-nxdomain"
        elif nxdomain is False:
            return None
        else:
            # Inconclusive resolution (rate-limited/error): only keep when
            # dnsx reported no A/AAAA and status indicates no data.
            if (not has_a_records) and status_u in ("NOERROR", "NODATA") and cname_status_u in ("NXDOMAIN", "NODATA", ""):
                # still too weak without NXDOMAIN; avoid false positive.
                return None
            return None

    host_l = (host or "").lower().rstrip(".")
    cname_l = (cname or "").lower().rstrip(".")
    return {
        "provider": provider["provider"],
        "provider_slug": provider["slug"],
        "severity": "high",
        "reason": reason,
        "description": (
            f"Host {host_l} has CNAME {cname_l} matching provider {provider['provider']} "
            f"but the CNAME target is dangling ({reason}). This is a takeover candidate; "
            f"claim requires proof of control on the provider."
        ),
        "evidence": {
            "host": host_l,
            "cname": cname_l,
            "provider": provider["provider"],
            "provider_slug": provider["slug"],
            "dangling": True,
            "reason": reason,
            "dns_status": status_u or None,
            # Machine-decidable expectation for downstream validation/candidate handling.
            "expected_result": f"dns_status == NXDOMAIN for {cname_l}",
            "decidable": True,
        },
    }
