import enum
import json
import re
from typing import List, Optional
from .common.base_server import BaseSecurityServer
from .common.parsers import NucleiResult, NucleiFinding


from .common.redaction import redact_text as _redact_tool_output

class NucleiTemplateCategory(str, enum.Enum):
    CVES = "cves"
    EXPOSURES = "exposures"
    VULNERABILITIES = "vulnerabilities"
    MISCONFIGURATION = "misconfiguration"
    DEFAULT = "default"


# Curated, bounded profiles to avoid noisy/full-template sprays by default.
NUCLEI_CURATED_PROFILES = {
    "safe-default": {
        "tags": ["tech", "misconfig", "exposure", "default-login", "config", "panel"],
        "severity": ["info", "low", "medium", "high", "critical"],
    },
    "cves-critical": {
        "tags": ["cve"],
        "severity": ["critical", "high"],
    },
    "misconfig": {
        "tags": ["misconfig", "config", "exposure"],
        "severity": ["low", "medium", "high", "critical"],
    },
    "exposures": {
        "tags": ["exposure", "token", "key", "config"],
        "severity": ["low", "medium", "high", "critical"],
    },
}

class NucleiServer(BaseSecurityServer):
    def __init__(self):
        super().__init__("Nuclei Server")
        self.setup_tools()

    def setup_tools(self):
        @self.mcp.tool()
        async def run_nuclei_scan(target: str, category: str = "default", headers: Optional[List[str]] = None, caller: Optional[str] = None) -> NucleiResult:
            """Run a Nuclei scan against a target.

            category must be one of: default (all http templates), cves,
            exposures, vulnerabilities, misconfiguration. Use "default" unless
            you are looking for a specific class of issue.
            """
            self.verify_caller("run_nuclei_scan", caller)
            self.validate_target(target)

            cmd = ["nuclei", "-u", target, "-jsonl", "-silent", "-dc", "-c", "15", "-timeout", "5", "-retries", "1"]
            import os, tempfile, stat
            header_file = None
            safe_headers = [h for h in (headers or []) if h and "\n" not in h and "\r" not in h and ":" in h]
            if safe_headers:
                fd, header_file = tempfile.mkstemp(prefix="nuclei_hdr_", suffix=".txt")
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    for h in safe_headers:
                        f.write(h + "\n")
                os.chmod(header_file, stat.S_IRUSR | stat.S_IWUSR)
                cmd.extend(["-H", header_file])

            raw_cat = category.value if hasattr(category, "value") else str(category or "default")
            cat = raw_cat.lower().strip()
            allowed = {c.value for c in NucleiTemplateCategory} | set(NUCLEI_CURATED_PROFILES.keys())
            if cat not in allowed:
                return NucleiResult(
                    findings=[],
                    raw_output=f"Invalid category '{raw_cat}'. Allowed: {', '.join(sorted(allowed))}.",
                )

            if cat in NUCLEI_CURATED_PROFILES:
                prof = NUCLEI_CURATED_PROFILES[cat]
                cmd.extend(["-tags", ",".join(prof["tags"]), "-severity", ",".join(prof["severity"])])
            elif cat != NucleiTemplateCategory.DEFAULT.value:
                cmd.extend(["-t", f"http/{cat}"])

            try:
                res = await self.run_tool(cmd, timeout=600)
            finally:
                if header_file:
                    try:
                        os.remove(header_file)
                    except OSError:
                        pass

            if not res.get("success") and not res.get("stdout"):
                return NucleiResult(findings=[], raw_output=res.get("error") or res.get("stderr") or "Nuclei scan produced no output.")

            return self.parse_nuclei_output(res.get("stdout", ""))

    def parse_nuclei_output(self, stdout: str) -> NucleiResult:
        findings = []
        for line in stdout.strip().split("\n"):
            if not line:
                continue
            try:
                data = json.loads(line)
                info = data.get("info", {}) or {}
                findings.append(NucleiFinding(
                    template_id=str(data.get("template-id") or ""),
                    info=info if isinstance(info, dict) else {},
                    type=str(data.get("type") or ""),
                    host=str(data.get("host") or data.get("url") or ""),
                    matched_at=str(data.get("matched-at") or data.get("matched") or data.get("url") or ""),
                    severity=str((info.get("severity") if isinstance(info, dict) else None) or "unknown"),
                ))
            except json.JSONDecodeError:
                continue
        return NucleiResult(findings=findings, raw_output=_redact_tool_output(stdout))

if __name__ == "__main__":
    server = NucleiServer()
    server.mcp.run()
