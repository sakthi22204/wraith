import json
from typing import Dict, List, Optional
from .base import ReconTool
from ..schemas import ToolResults, HostResult, FindingResult
from ..config import settings
from ..takeover import evaluate_takeover


class DnsxTool(ReconTool):
    # Slow fan-out tool: needs more than the global TOOL_TIMEOUT budget.
    timeout = 600

    def __init__(self):
        super().__init__(name="dnsx", image="projectdiscovery/dnsx:latest")

    def get_command(self, domain: str) -> List[str]:
        # Default command stays byte-identical. Opt-in takeover mode adds CNAME/
        # rcode collection so dangling-provider NXDOMAIN checks are decidable.
        if getattr(settings, "RECON_TAKEOVER_CHECKS", False):
            return ["-d", domain, "-json", "-recon", "-a", "-aaaa", "-cname", "-rcode", "noerror,nxdomain,servfail,refused"]
        return ["-d", domain, "-resp-only", "-json"]

    @staticmethod
    def _list(value) -> List[str]:
        if value is None:
            return []
        if isinstance(value, list):
            return [str(v) for v in value if v]
        return [str(value)]

    def parse_output(self, output: str, domain: str = "") -> ToolResults:
        results = ToolResults()
        seen_hosts = set()
        seen_takeover = set()
        takeover_enabled = bool(getattr(settings, "RECON_TAKEOVER_CHECKS", False))
        for line in (output or "").strip().split("\n"):
            if not line:
                continue
            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                continue
            host = str(data.get("host") or data.get("name") or "").strip().lower().rstrip(".")
            if not host:
                continue
            if host not in seen_hosts:
                seen_hosts.add(host)
                results.hosts.append(HostResult(value=host, source_tool=self.name))

            cnames = [c.lower().rstrip(".") for c in (self._list(data.get("cname")) + self._list(data.get("cnames")))]
            a_records = self._list(data.get("a")) + self._list(data.get("aaaa"))
            # pd dnsx json fields vary by version; capture any explicit status/rcode.
            status = str(data.get("status_code") or data.get("rcode") or data.get("response_code") or "").upper()
            # Some builds report CNAME target status separately.
            cname_status = str(data.get("cname_status_code") or "").upper()

            # Record raw CNAME observation as a note (no secret material).
            if cnames:
                results.notes.append(f"dnsx cname host={host} targets={','.join(cnames[:5])} status={status or 'unknown'}")

            if not takeover_enabled:
                continue

            for cname in cnames:
                # Deterministic takeover precondition: CNAME points to a known
                # provider and resolving/returned status indicates dangling
                # (NXDOMAIN / NOERROR+no answer). We never claim takeover
                # without that machine-decidable signal.
                candidate = evaluate_takeover(host=host, cname=cname, status=status, cname_status=cname_status, has_a_records=bool(a_records))
                if not candidate:
                    continue
                key = (host, cname, candidate["provider"])
                if key in seen_takeover:
                    continue
                seen_takeover.add(key)
                results.findings.append(FindingResult(
                    host=host,
                    url=f"dns://{host}",
                    method="DNS",
                    source_tool=self.name,
                    vuln_type="Subdomain Takeover",
                    severity=candidate["severity"],
                    title=f"Possible subdomain takeover: {host} -> {cname}",
                    description=candidate["description"],
                    template_id=f"dangling-cname-{candidate['provider_slug']}",
                    evidence=json.dumps(candidate["evidence"], sort_keys=True),
                ))
                results.notes.append(
                    f"dnsx takeover-candidate host={host} cname={cname} provider={candidate['provider']} reason={candidate['reason']}"
                )
        return results
