"""Phase 1.9 scanner toolkit: web scanners exposed as gated MCP tools.

Each tool follows the same contract as sqlmap/nuclei in this stack:

- `verify_caller` + `validate_url` before anything runs;
- one fixed `argv` list passed to `create_subprocess_exec` (no shell, so no
  argument can become a second command);
- a tri-state verdict (`ScannerResult`): findings non-empty when the scanner
  prints its own positive signals, `inconclusive=True` when it produced no
  output at all (timeout, missing binary, tool absent from the image), and
  otherwise a clean "it ran and reported nothing".

A scanner's own conclusion markers decide the verdict; `res["success"]` is
never consulted for the negative direction, for the same reason sqlmap's is
not -- a tool can exit non-zero while still printing a complete clean result.
"""

import json
import re
from typing import Callable, Dict, List, Optional, Tuple
import httpx
from .common.base_server import BaseSecurityServer
from .common.parsers import ScannerResult
from .common.redaction import redact_headers, REDACTED, redact_text
from .common.header_proxy import HeaderInjectingProxy

_SENSITIVE_OUT_RE = re.compile(r"(?i)(authorization|cookie|set-cookie|x-api-key|x-csrf-token|proxy-authorization|bearer\s+[a-z0-9._\-]+|password|secret|token|session)")


def _redact_raw_output(text: Optional[str]) -> Optional[str]:
    return redact_text(text)

ARJUN_TIMEOUT_SECONDS = 300
DALFOX_TIMEOUT_SECONDS = 300
DOMDIG_TIMEOUT_SECONDS = 300
DOMSCAN_TIMEOUT_SECONDS = 300
CORSY_TIMEOUT_SECONDS = 180
COMMIX_TIMEOUT_SECONDS = 300
FFUF_TIMEOUT_SECONDS = 300
FEROXBUSTER_TIMEOUT_SECONDS = 300
GHAURI_TIMEOUT_SECONDS = 600
JWT_TIMEOUT_SECONDS = 180
NIKTO_TIMEOUT_SECONDS = 330
XSSTRIKE_TIMEOUT_SECONDS = 240

# Paths of the git-installed tools. Apt-installed tools (arjun, dalfox, commix,
# nikto, xsstrike) are on PATH.
CORSY_SCRIPT = "/opt/Corsy/corsy.py"
DOMDIG_SCRIPT = "/opt/domdig/domdig.js"
DOMSCAN_SCRIPT = "/opt/domscan/scan.js"
JWT_SCRIPT = "/opt/jwt_tool/jwt_tool.py"


# --- parsers ----------------------------------------------------------------
# Each takes the merged stdout+stderr of a completed run and returns the lines
# the scanner itself marked as findings. Kept module-level so the tri-state
# contract is unit-testable without spawning a scanner.

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*m")


def _clean_output(text: str) -> str:
    return _ANSI_ESCAPE_RE.sub("", text or "")


def _decode_json(text: str):
    cleaned = _clean_output(text)
    decoder = json.JSONDecoder()
    for match in re.finditer(r"[{[]", cleaned):
        try:
            value, _ = decoder.raw_decode(cleaned[match.start():])
            return value
        except json.JSONDecodeError:
            continue
    return None


def _finding_text(item) -> str:
    if isinstance(item, dict):
        return json.dumps(item, sort_keys=True, separators=(",", ":"))
    return str(item)


def _finding_list(value) -> List[str]:
    if isinstance(value, list):
        return [_finding_text(item) for item in value]
    if isinstance(value, dict):
        for key in ("findings", "vulnerabilities", "vulns", "results"):
            if isinstance(value.get(key), list):
                return [_finding_text(item) for item in value[key]]
    return []


def parse_arjun(combined: str) -> List[str]:
    """Arjun's parameter conclusions.

    Versions disagree on word order (`Found parameters: a, b` vs
    `Parameters found: a, b`) and the per-parameter line carries the source
    Arjun inferred from (`parameter detected: q, based on: http headers`). The
    per-parameter lines are the more useful finding, so they win; the summary
    is the fallback for output that only carries a list.
    """
    detected = [
        f"parameter detected: {m.group(1).strip().strip(',')} "
        f"(based on: {m.group(2).strip()})"
        for m in re.finditer(
            r"parameter detected:\s*([^,\n]+),\s*based on:\s*([^|\n]+)",
            combined, re.IGNORECASE)
    ]
    if detected:
        return detected
    findings = []
    for match in re.finditer(
            r"(?:Found parameters|Parameters found):\s*(.+)$",
            combined, re.IGNORECASE | re.MULTILINE):
        findings.append(f"parameters: {match.group(1).strip()}")
    return findings


DALFOX_LEGACY_VERDICT_MARKERS = ("[P]", "[K]", "[C]")
DALFOX_VERDICT_MARKERS = (
    '"findings"', '"findings_count"', '"meta"', '"target_summary"',
) + DALFOX_LEGACY_VERDICT_MARKERS
DALFOX_INCONCLUSIVE_VALUES = {
    "aborted", "error", "failed", "incomplete", "session_lost", "skipped",
    "timeout", "timed_out",
}


def _nested_values(value):
    if isinstance(value, dict):
        for nested in value.values():
            yield from _nested_values(nested)
    elif isinstance(value, list):
        for nested in value:
            yield from _nested_values(nested)
    else:
        yield value


def dalfox_reached_verdict(combined: str) -> bool:
    data = _decode_json(combined)
    if isinstance(data, dict):
        return any(key in data for key in (
            "findings", "meta", "target_summary", "targets"))
    if isinstance(data, list):
        return True
    cleaned = _clean_output(combined)
    return any(marker in cleaned for marker in DALFOX_LEGACY_VERDICT_MARKERS)


def dalfox_is_inconclusive(combined: str) -> bool:
    data = _decode_json(combined)
    if isinstance(data, dict):
        if data.get("incomplete") is True:
            return True
        meta = data.get("meta")
        if isinstance(meta, dict):
            if meta.get("incomplete") is True:
                return True
            try:
                if int(meta.get("failed_requests") or 0) > 0:
                    return True
            except (TypeError, ValueError):
                pass
        for value in _nested_values(data):
            if (isinstance(value, str)
                    and value.strip().lower() in DALFOX_INCONCLUSIVE_VALUES):
                return True
        return False
    cleaned = _clean_output(combined).lower()
    return any(term in cleaned for term in (
        "[e]", "error", "failed", "incomplete", "skipped", "timeout",
        "aborted", "session lost"))


def parse_dalfox(combined: str) -> List[str]:
    data = _decode_json(combined)
    if isinstance(data, dict) and "findings" in data:
        return _finding_list(data["findings"])
    if isinstance(data, list):
        return _finding_list(data)
    cleaned = _clean_output(combined)
    return [
        line.strip() for line in cleaned.splitlines()
        if re.match(r"^\[[PKC!]\]", line.strip())
    ]


DOMSCAN_IGNORE_MARKERS = (
    "[!] No URL or hash parameters found",
    "[!] No parameters to scan.",
    "[+] Found redirect",
)
DOMSCAN_FINDING_MARKERS = (
    "[!] Possible XSS:",
    "[!] Marker was reflected",
    "[!] Found marker",
    "[!] New Console Message",
)
DOMSCAN_CLEAN_MARKERS = ("[+] No findings! :(",)
DOMSCAN_SUMMARY_MARKER = "[+] There were findings for"
DOMSCAN_NOT_MARKERS = DOMSCAN_CLEAN_MARKERS + ("No findings",)
DOMSCAN_VERDICT_MARKERS = DOMSCAN_CLEAN_MARKERS + DOMSCAN_FINDING_MARKERS + (
    DOMSCAN_SUMMARY_MARKER,
)


def parse_domscan(combined: str) -> List[str]:
    findings: List[str] = []
    summary = ""
    for line in _clean_output(combined).splitlines():
        stripped = line.strip()
        if any(marker in stripped for marker in DOMSCAN_IGNORE_MARKERS):
            continue
        if DOMSCAN_SUMMARY_MARKER in stripped:
            summary = stripped
            continue
        if any(marker in stripped for marker in DOMSCAN_FINDING_MARKERS):
            findings.append(stripped)
    if summary and not findings:
        findings.append(summary)
    return findings


DOMDIG_VERDICT_MARKERS = ("[]", '"type"', '"payload"', '"confirmed"')


def domdig_reached_verdict(combined: str) -> bool:
    return _decode_json(combined) is not None


def parse_domdig(combined: str) -> List[str]:
    return _finding_list(_decode_json(combined))


_CORSY_HEADER_RE = re.compile(
    r"(access-control-allow|acao\s+header|acac\s+header)", re.IGNORECASE)


def parse_corsy(combined: str) -> List[str]:
    """Corsy surfaces the response ACAO/ACAC headers it considers misconfigured.

    Corsy's own report renders the pair as ``ACAO Header:`` / ``ACAC Header:``
    rather than the raw header names, so both spellings are accepted.
    """
    return [
        line.strip() for line in combined.splitlines()
        if _CORSY_HEADER_RE.search(line)
    ]


# commix's wording depends on the version: older output pairs
# `(vulnerable)` / `(not vulnerable)` with its own conclusion, current (4.x)
# prints "does not seem to be injectable" / "do not appear to be injectable"
# instead. Both spellings are the tool's verdict; anything else (a banner, a
# prompt it could not answer) is not.
COMMIX_NOT_MARKERS = (
    "(not vulnerable)",
    "does not seem to be injectable",
    "do not appear to be injectable",
    "might not be injectable",
)
COMMIX_VULNERABLE_MARKERS = (
    "(vulnerable)",
    "seems to be injectable",
    "appears to be injectable",
)


def parse_commix(combined: str) -> List[str]:
    """Commix's own conclusion, in either the legacy or 4.x phrasing."""
    if any(marker in combined for marker in COMMIX_NOT_MARKERS):
        return []
    if any(marker in combined for marker in COMMIX_VULNERABLE_MARKERS):
        return ["the parameter is vulnerable to OS command injection"]
    return []


GHAURI_NOT_MARKERS = ("not vulnerable", "not injectable", "does not appear")
GHAURI_VULN_MARKERS = ("appears to be injectable", "is vulnerable")


def parse_ghauri(combined: str) -> List[str]:
    """Not-checked first: 'not vulnerable' must not be read as a positive."""
    if any(marker in combined for marker in GHAURI_NOT_MARKERS):
        return []
    if any(marker in combined for marker in GHAURI_VULN_MARKERS):
        return ["the parameter appears to be injectable (SQL injection)"]
    return []


def parse_jwt_tool(combined: str) -> List[str]:
    """jwt_tool's decoded header/payload blocks plus exploit and alert lines."""
    findings: List[str] = []
    capture = False
    for line in combined.splitlines():
        stripped = line.strip()
        if not stripped:
            if capture:
                capture = False
            continue
        if stripped.startswith("*** Decoded") or stripped.startswith("Decoded Token Values"):
            capture = True
            continue
        if capture:
            findings.append(stripped)
            continue
        low = stripped.lower()
        if stripped.startswith("jwttool_") or "exploit:" in low:
            findings.append(stripped)
            continue
        if "[!]" in stripped or "success" in low or "vulnerab" in low:
            findings.append(stripped)
    seen: set = set()
    return [f for f in findings if not (f in seen or seen.add(f))]


def parse_nikto(combined: str) -> List[str]:
    """Every `+ ` line nikto prints is an observation/finding."""
    return [
        match.group(1).strip()
        for match in re.finditer(r"^\+\s*(.+)$", combined, re.MULTILINE)
        if match.group(1).strip()
    ]


XSSTRIKE_FINDING_RE = re.compile(
    r"^\[\+\]\s*(.*(?:[Rr]eflected|script|XSS|vulnerab|[Ii]njection).*)$",
    re.MULTILINE)


def parse_xsstrike(combined: str) -> List[str]:
    return [match.group(1).strip() for match in XSSTRIKE_FINDING_RE.finditer(combined)]


def parse_ffuf(combined: str) -> List[str]:
    findings = []
    for line in combined.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue
        url = data.get("url") or data.get("input", {}).get("FUZZ")
        status = data.get("status")
        length = data.get("length")
        words = data.get("words")
        if not url:
            continue
        if isinstance(status, int) and status not in {200, 201, 204, 301, 302, 307, 401, 403, 405, 500}:
            continue
        findings.append(f"ffuf: status={status} length={length} words={words} url={url}")
    # dedupe preserving order
    seen = set()
    uniq = []
    for f in findings:
        if f not in seen:
            seen.add(f)
            uniq.append(f)
    return uniq


def parse_feroxbuster(combined: str) -> List[str]:
    findings = []
    for line in combined.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            m = re.search(r"\b(200|201|204|301|302|307|401|403|405|500)\b\s+\S+\s+(https?://\S+)", line)
            if m:
                findings.append(f"feroxbuster: status={m.group(1)} url={m.group(2)}")
            continue
        if data.get("type") != "response":
            continue
        status = data.get("status")
        url = data.get("url")
        if isinstance(status, int) and status not in {200, 201, 204, 301, 302, 307, 401, 403, 405, 500}:
            continue
        if url:
            findings.append(f"feroxbuster: status={status} url={url}")
    seen = set()
    uniq = []
    for f in findings:
        if f not in seen:
            seen.add(f)
            uniq.append(f)
    return uniq




def _safe_headers(headers: Optional[List[str]]) -> List[str]:
    return [h for h in (headers or []) if h and "\n" not in h and "\r" not in h and ":" in h]


def _headers_map(headers: Optional[List[str]]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for h in _safe_headers(headers):
        name, value = h.split(":", 1)
        n = name.strip()
        v = value.strip()
        if n:
            out[n] = v
    return out


def _cookie_string(headers: Optional[List[str]], cookies: Optional[List[str]] = None) -> Optional[str]:
    parts: List[str] = []
    for h in _safe_headers(headers):
        name, value = h.split(":", 1)
        if name.strip().lower() == "cookie" and value.strip():
            parts.append(value.strip())
    for c in (cookies or []):
        if c and "\n" not in c and "\r" not in c and c.strip():
            parts.append(c.strip())
    if not parts:
        return None
    return "; ".join(parts)


async def _with_header_proxy(headers: Optional[List[str]], cookies: Optional[List[str]], fn):
    hdr_map = _headers_map(headers)
    cookie = _cookie_string(headers, cookies)
    if cookie:
        hdr_map["Cookie"] = cookie
    if not hdr_map:
        return await fn(None, None)
    async with HeaderInjectingProxy(hdr_map) as proxy:
        env = {"HTTP_PROXY": proxy.url, "HTTPS_PROXY": proxy.url, "http_proxy": proxy.url, "https_proxy": proxy.url, "NO_PROXY": "", "no_proxy": ""}
        return await fn(proxy, env)
class WebToolsServer(BaseSecurityServer):
    def __init__(self):
        super().__init__("Web Tools Server")
        self.setup_tools()

    async def _scan(self, tool: str, target: str, cmd: List[str],
                    timeout: int, parser, verdict: Optional[Tuple[str, ...]] = None,
                    verdict_parser: Optional[Callable[[str], bool]] = None,
                    inconclusive_parser: Optional[Callable[[str], bool]] = None,
                    env: Optional[Dict[str, str]] = None,
                    ) -> ScannerResult:
        """Run a scanner and turn its output into findings.

        ``verdict`` names the strings that constitute the tool's own
        conclusion. A scanner that starts, prints its banner and then bails out
        (a prompt it could not answer, a target it refused) still writes to
        stdout; without this it would be parsed into ``findings=[]`` and read as
        a clean result. When none of the verdict markers are present the run is
        reported as inconclusive instead, which callers already treat as "no
        usable verdict" rather than "nothing found".
        """
        res = await self.run_tool(cmd, timeout=timeout, env=env)
        stdout = res.get("stdout") or ""
        combined = stdout + "\n" + (res.get("stderr") or "")
        if not stdout.strip():
            return ScannerResult(
                tool=tool, target=target, findings=[], inconclusive=True,
                raw_output=_redact_raw_output(
                    res.get("error")
                    or res.get("stderr")
                    or f"{tool} produced no output, so it reached no verdict."
                ),
            )
        findings = parser(combined)
        if verdict_parser is not None:
            reached_verdict = verdict_parser(combined)
        else:
            reached_verdict = (verdict is None
                               or any(marker in combined for marker in verdict))
        scan_inconclusive = (inconclusive_parser(combined)
                             if inconclusive_parser is not None else False)
        return ScannerResult(
            tool=tool, target=target, findings=[_redact_raw_output(f) if isinstance(f,str) else f for f in findings],
            inconclusive=scan_inconclusive or not reached_verdict,
            raw_output=_redact_raw_output(stdout),
        )

    def setup_tools(self):
        @self.mcp.tool()
        async def run_arjun(url: str, headers: Optional[List[str]] = None, caller: Optional[str] = None) -> ScannerResult:
            """Discover URL/body parameters with Arjun.

            Arjun fuzzes parameter names against the target URL and reports the
            ones the endpoint accepts. Parameter discovery is a finding, not a
            vulnerability; use the result to learn what inputs the endpoint
            processes. Gated on scope and a signed grant before anything runs.
            """
            self.verify_caller("run_arjun", caller)
            self.validate_url(url)
            cmd = ["arjun", "-u", url]
            safe_headers = _safe_headers(headers)
            if safe_headers and url.lower().startswith("https://"):
                return ScannerResult(tool="arjun", target=url, findings=[], inconclusive=True,
                                     raw_output="arjun header injection via argv disabled for secret safety; https header injection requires tool-native secure header support")
            async def _run(_proxy, env):
                return await self._scan("arjun", url, cmd, ARJUN_TIMEOUT_SECONDS, parse_arjun,
                                        verdict=("Parameters found:", "Found parameters:",
                                                 "No parameters were discovered", "parameter detected:"),
                                        env=env)
            return await _with_header_proxy(safe_headers, None, _run)

        @self.mcp.tool()
        async def run_dalfox(url: str, headers: Optional[List[str]] = None, cookies: Optional[List[str]] = None,
                             caller: Optional[str] = None) -> ScannerResult:
            """Scan a URL for XSS with Dalfox.

            Dalfox runs its XSS payload battery against the URL and reports each
            verified reflection/PoC. Gated on scope and a signed grant; this is
            an automated XSS scanner, so use only on targets you are authorized
            to inject into.
            """
            self.verify_caller("run_dalfox", caller)
            self.validate_url(url)
            cmd = ["dalfox", "scan", url, "--format", "json", "--no-color"]
            safe_headers = _safe_headers(headers)
            safe_cookies = [c for c in (cookies or []) if c and "\n" not in c and "\r" not in c]
            if (safe_headers or safe_cookies) and url.lower().startswith("https://"):
                return ScannerResult(tool="dalfox", target=url, findings=[], inconclusive=True,
                                     raw_output="dalfox header/cookie injection via argv disabled for secret safety; https header injection requires tool-native secure header support")
            async def _run(_proxy, env):
                return await self._scan("dalfox", url, cmd, DALFOX_TIMEOUT_SECONDS, parse_dalfox,
                                        verdict=DALFOX_VERDICT_MARKERS, verdict_parser=dalfox_reached_verdict,
                                        inconclusive_parser=dalfox_is_inconclusive, env=env)
            return await _with_header_proxy(safe_headers, safe_cookies, _run)

        @self.mcp.tool()
        async def run_domscan(url: str, headers: Optional[List[str]] = None, caller: Optional[str] = None) -> ScannerResult:
            """Scan DOM sinks with DOMscan (Headless). Supports cookie and arbitrary headers."""
            self.verify_caller("run_domscan", caller)
            self.validate_url(url)
            cmd = ["node", DOMSCAN_SCRIPT, url, "--headless", "--nosandbox", "--guessParameters"]
            safe_headers = _safe_headers(headers)
            if safe_headers and url.lower().startswith("https://"):
                return ScannerResult(tool="domscan", target=url, findings=[], inconclusive=True,
                                     raw_output="domscan header injection via argv disabled for secret safety; https header injection requires tool-native secure header support")
            async def _run(_proxy, env):
                res = await self._scan("domscan", url, cmd, DOMSCAN_TIMEOUT_SECONDS, parse_domscan, verdict=DOMSCAN_NOT_MARKERS, env=env)
                res.capabilities = {"supports_cookie_auth": True, "supports_arbitrary_headers": True, "header_mode": "localhost_proxy_no_argv"}
                return res
            return await _with_header_proxy(safe_headers, None, _run)

        @self.mcp.tool()
        async def run_domdig(url: str, headers: Optional[List[str]] = None, caller: Optional[str] = None) -> ScannerResult:
            self.verify_caller("run_domdig", caller)
            self.validate_url(url)
            cmd = ["node", DOMDIG_SCRIPT, url, "-J", "-q", "-x", "5"]
            safe_headers = _safe_headers(headers)
            if safe_headers and url.lower().startswith("https://"):
                return ScannerResult(tool="domdig", target=url, findings=[], inconclusive=True,
                                     raw_output="domdig header injection via argv disabled for secret safety; https header injection requires tool-native secure header support")
            async def _run(_proxy, env):
                res = await self._scan("domdig", url, cmd, DOMDIG_TIMEOUT_SECONDS, parse_domdig, verdict_parser=domdig_reached_verdict, env=env)
                res.capabilities = {"supports_cookie_auth": True, "supports_arbitrary_headers": True, "header_mode": "localhost_proxy_no_argv"}
                return res
            return await _with_header_proxy(safe_headers, None, _run)

        @self.mcp.tool()
        async def run_corsy(url: str, headers: Optional[List[str]] = None, caller: Optional[str] = None) -> ScannerResult:
            """Check a target's CORS policy with Corsy.

            The finding lines are the `Access-Control-Allow-Origin` /
            `-Credentials` headers Corsy saw on the response; grade the policy
            from those, e.g. a reflected origin paired with credentials. Gated
            on scope and a signed grant.
            """
            self.verify_caller("run_corsy", caller)
            self.validate_url(url)
            cmd = ["python3", CORSY_SCRIPT, "-u", url]
            safe_headers = _safe_headers(headers)
            if safe_headers and url.lower().startswith("https://"):
                return ScannerResult(tool="corsy", target=url, findings=[], inconclusive=True,
                                     raw_output="corsy header injection via argv disabled for secret safety; https header injection requires tool-native secure header support")
            async def _run(_proxy, env):
                return await self._scan("corsy", url, cmd, CORSY_TIMEOUT_SECONDS, parse_corsy, env=env)
            return await _with_header_proxy(safe_headers, None, _run)

        @self.mcp.tool()
        async def run_ffuf(url: str, wordlist: str = "/usr/share/seclists/Discovery/Web-Content/common.txt",
                           headers: Optional[List[str]] = None, caller: Optional[str] = None) -> ScannerResult:
            self.verify_caller("run_ffuf", caller)
            self.validate_url(url)
            if "FUZZ" not in url:
                return ScannerResult(tool="ffuf", target=url, findings=[], inconclusive=True,
                                     raw_output="ffuf requires FUZZ placeholder in url")
            cmd = ["ffuf", "-u", url, "-w", wordlist, "-of", "json", "-s", "-mc", "200,201,204,301,302,307,401,403,405,500"]
            safe_headers = _safe_headers(headers)
            if safe_headers and url.lower().startswith("https://"):
                return ScannerResult(tool="ffuf", target=url, findings=[], inconclusive=True,
                                     raw_output="ffuf header injection via argv disabled for secret safety; https header injection requires tool-native secure header support")
            async def _run(_proxy, env):
                return await self._scan("ffuf", url, cmd, FFUF_TIMEOUT_SECONDS, parse_ffuf, verdict=("results", "url", "status"), env=env)
            return await _with_header_proxy(safe_headers, None, _run)

        @self.mcp.tool()
        async def run_feroxbuster(url: str, wordlist: str = "/usr/share/seclists/Discovery/Web-Content/common.txt",
                                  headers: Optional[List[str]] = None, cookies: Optional[List[str]] = None,
                                  caller: Optional[str] = None) -> ScannerResult:
            self.verify_caller("run_feroxbuster", caller)
            self.validate_url(url)
            cmd = ["feroxbuster", "-u", url, "-w", wordlist, "--silent", "--json", "-k", "-n"]
            safe_headers = _safe_headers(headers)
            safe_cookies = [c for c in (cookies or []) if c and "\n" not in c and "\r" not in c]
            if (safe_headers or safe_cookies) and url.lower().startswith("https://"):
                return ScannerResult(tool="feroxbuster", target=url, findings=[], inconclusive=True,
                                     raw_output="feroxbuster header/cookie injection via argv disabled for secret safety; https header injection requires tool-native secure header support")
            async def _run(_proxy, env):
                return await self._scan("feroxbuster", url, cmd, FEROXBUSTER_TIMEOUT_SECONDS, parse_feroxbuster,
                                        verdict=("\"type\":\"response\"", "status", "url"), env=env)
            return await _with_header_proxy(safe_headers, safe_cookies, _run)

        @self.mcp.tool()
        async def run_commix(url: str, param: Optional[str] = None,
                             method: str = "GET", data: Optional[str] = None,
                             headers: Optional[List[str]] = None, cookie: Optional[str] = None,
                             caller: Optional[str] = None) -> ScannerResult:
            """Test a URL/parameter for OS command injection with Commix.

            Uses Commix's own `(vulnerable)` / `(not vulnerable)` conclusion.
            Gated on scope and a signed grant; only run against targets you are
            authorized to test for command injection.
            """
            self.verify_caller("run_commix", caller)
            self.validate_url(url)
            # commix treats any non-TTY stdin as a target list and silently
            # ignores -u, so a piped invocation would exit after its banner with
            # no tests run. --ignore-stdin forces URL mode. The answer override
            # is the other silent bail-out: the target answers 500 to the
            # heuristic probe and commix's batch default is to skip the rest of
            # the scan, which would otherwise read as "not vulnerable".
            cmd = ["commix", "--url", url, "--batch", "--level=1",
                   "--ignore-stdin",
                   "--answers=ignore HTTP response code=Y"]
            if param:
                cmd.extend(["-p", param])
            if method != "GET":
                cmd.extend(["--method", method])
            if data:
                cmd.extend(["--data", data])
            safe_headers = _safe_headers(headers)
            safe_cookie = cookie if (cookie and "\n" not in cookie and "\r" not in cookie) else None
            if (safe_headers or safe_cookie) and url.lower().startswith("https://"):
                return ScannerResult(tool="commix", target=url, findings=[], inconclusive=True,
                                     raw_output="commix header/cookie injection via argv disabled for secret safety; https header injection requires tool-native secure header support")
            async def _run(_proxy, env):
                return await self._scan("commix", url, cmd, COMMIX_TIMEOUT_SECONDS, parse_commix,
                                        verdict=COMMIX_VULNERABLE_MARKERS + COMMIX_NOT_MARKERS, env=env)
            return await _with_header_proxy(safe_headers, [safe_cookie] if safe_cookie else None, _run)

        @self.mcp.tool()
        async def run_ghauri(url: str, param: Optional[str] = None,
                             method: str = "GET", data: Optional[str] = None,
                             headers: Optional[List[str]] = None, cookie: Optional[str] = None,
                             caller: Optional[str] = None) -> ScannerResult:
            """Test a URL/parameter for SQL injection with Ghauri.

            Injected-only verification by default (`--smart` is deliberately
            not passed so ghauri behaves like the batch tools beside it).
            Gated on scope and a signed grant; only run against targets you are
            authorized to test.
            """
            self.verify_caller("run_ghauri", caller)
            self.validate_url(url)
            cmd = ["ghauri", "-u", url, "--batch"]
            if param:
                cmd.extend(["-p", param])
            if method != "GET":
                cmd.extend(["--method", method])
            if data:
                cmd.extend(["--data", data])
            safe_headers = _safe_headers(headers)
            safe_cookie = cookie if (cookie and "\n" not in cookie and "\r" not in cookie) else None
            if (safe_headers or safe_cookie) and url.lower().startswith("https://"):
                return ScannerResult(tool="ghauri", target=url, findings=[], inconclusive=True,
                                     raw_output="ghauri header/cookie injection via argv disabled for secret safety; https header injection requires tool-native secure header support")
            async def _run(_proxy, env):
                return await self._scan("ghauri", url, cmd, GHAURI_TIMEOUT_SECONDS, parse_ghauri,
                                        verdict=GHAURI_NOT_MARKERS + GHAURI_VULN_MARKERS, env=env)
            return await _with_header_proxy(safe_headers, [safe_cookie] if safe_cookie else None, _run)

        @self.mcp.tool()
        async def run_jwt_tool(token: str, target: str, mode: str = "alg",
                               pubkey: Optional[str] = None,
                               caller: Optional[str] = None) -> ScannerResult:
            """Decode a JWT and test it against a target with jwt_tool.

            Always decodes the token (the header/payload blocks are returned as
            findings). With `target` set, tests the token's algorithm handling
            against that URL with the named mode: `alg` (alg:none forgery),
            `none` (null signature), `er` (forced-error scan), or `key`
            (RS256->HS256 key confusion, which needs `pubkey` as a PEM path).
            The token is echoed back in the Authorization header so jwt_tool can
            substitute the forged value, and the destination is gated on scope
            and a signed grant like every other network tool here.
            """
            self.verify_caller("run_jwt_tool", caller)
            if mode not in ("alg", "none", "er", "key"):
                raise ValueError(f"unsupported jwt mode '{mode}'")
            if mode == "key" and not pubkey:
                raise ValueError("jwt mode 'key' requires the target's public key PEM")
            self.validate_url(target)
            import os, tempfile, stat
            if target.lower().startswith("https://"):
                return ScannerResult(tool="jwt_tool", target=target, findings=[], inconclusive=True,
                                     raw_output="jwt_tool auth header injection via argv disabled for secret safety; https requires secure header-file/proxy support")
            fd, token_file = tempfile.mkstemp(prefix="jwt_", suffix=".txt")
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(token.strip() + "\n")
            os.chmod(token_file, stat.S_IRUSR | stat.S_IWUSR)
            try:
                cmd = ["python3", JWT_SCRIPT, token_file]
                if mode == "er":
                    cmd.extend(["-M", "er"])
                elif mode == "key":
                    cmd.extend(["-X", "k", "-pk", pubkey])
                else:
                    cmd.extend(["-X", {"alg": "a", "none": "n"}[mode]])
                # Inject Authorization via localhost proxy; do not pass token in argv.
                cmd.extend(["-t", target])
                async def _run(_proxy, env):
                    return await self._scan("jwt_tool", target, cmd, JWT_TIMEOUT_SECONDS, parse_jwt_tool, env=env)
                return await _with_header_proxy([f"Authorization: Bearer {token.strip()}"], None, _run)
            finally:
                try:
                    os.remove(token_file)
                except OSError:
                    pass

        @self.mcp.tool()
        async def run_nikto(url: str, headers: Optional[List[str]] = None, maxtime: str = "60s", caller: Optional[str] = None) -> ScannerResult:
            """Web server scan with Nikto.

            Returns every `+` observation line (server header, interesting
            files, OSVDB items, CVEs). Can be slow; the run is capped with
            `-maxtime` and the verdict is tri-state like the other scanners.
            Gated on scope and a signed grant.
            """
            self.verify_caller("run_nikto", caller)
            self.validate_url(url)
            import os, tempfile, stat
            safe_maxtime = maxtime if isinstance(maxtime,str) and re.fullmatch(r"[0-9]{1,4}s?", maxtime) else "60s"
            cmd = ["nikto", "-h", url, "-nointeractive", "-maxtime", safe_maxtime]
            env: Dict[str, str] = {}
            header_file = None
            safe_headers = [h for h in (headers or []) if h and "\n" not in h and "\r" not in h and ":" in h]
            if safe_headers:
                fd, header_file = tempfile.mkstemp(prefix="nikto_hdr_", suffix=".txt")
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    for h in safe_headers:
                        f.write(h + "\n")
                os.chmod(header_file, stat.S_IRUSR | stat.S_IWUSR)
                env["NIKTO_HEADERS_FILE"] = header_file
            try:
                res = await self._scan("nikto", url, cmd, NIKTO_TIMEOUT_SECONDS, parse_nikto, env=env or None)
            finally:
                if header_file:
                    try:
                        os.remove(header_file)
                    except OSError:
                        pass
            res.capabilities = {"supports_cookie_auth": True, "supports_arbitrary_headers": True, "header_mode": "env_file_NIKTO_HEADERS_FILE"}
            return res

        @self.mcp.tool()
        async def run_xsstrike(url: str, data: Optional[str] = None,
                               headers: Optional[List[str]] = None,
                               caller: Optional[str] = None) -> ScannerResult:
            """Test a URL for reflected XSS with XSStrike.

            XSStrike's `[+]` reflection/scripting lines are the findings; the
            `--skip` flag answers its "continue?" prompt non-interactively so
            the run stays bounded. Gated on scope and a signed grant; only run
            against targets you are authorized to inject into.
            """
            self.verify_caller("run_xsstrike", caller)
            self.validate_url(url)
            cmd = ["xsstrike", "-u", url, "--skip"]
            if data:
                cmd.extend(["--data", data])
            safe_headers = _safe_headers(headers)
            if safe_headers and url.lower().startswith("https://"):
                return ScannerResult(tool="xsstrike", target=url, findings=[], inconclusive=True,
                                     raw_output="xsstrike header injection via argv disabled for secret safety; https header injection requires tool-native secure header support")
            async def _run(_proxy, env):
                return await self._scan("xsstrike", url, cmd, XSSTRIKE_TIMEOUT_SECONDS, parse_xsstrike, env=env)
            return await _with_header_proxy(safe_headers, None, _run)


        @self.mcp.tool()
        async def run_schemathesis(url: str, schema_url: str = "", headers: Optional[List[str]] = None, max_examples: int = 10, caller: Optional[str] = None) -> ScannerResult:
            """Bounded Schemathesis API fuzzing. Schema required; never runs unbounded generation."""
            self.verify_caller("run_schemathesis", caller)
            self.validate_url(url)
            schema = (schema_url or "").strip()
            if not schema:
                return ScannerResult(tool="schemathesis", target=url, findings=[], inconclusive=True, raw_output="schema_url required for bounded Schemathesis run")
            self.validate_url(schema)
            try:
                max_examples = max(1, min(int(max_examples or 10), 25))
            except Exception:
                max_examples = 10
            cmd = ["schemathesis", "run", schema, "--url", url, "--max-examples", str(max_examples), "--checks", "not_a_server_error", "--phases=examples,fuzzing"]
            safe_headers = _safe_headers(headers)
            if safe_headers and (url.lower().startswith("https://") or schema.lower().startswith("https://")):
                return ScannerResult(tool="schemathesis", target=url, findings=[], inconclusive=True, raw_output="schemathesis header injection via argv disabled for secret safety; https header injection requires tool-native secure header support")
            async def _run(_proxy, env):
                return await self._scan("schemathesis", url, cmd, 300, parse_schemathesis, env=env)
            return await _with_header_proxy(safe_headers, None, _run)

        @self.mcp.tool()
        async def run_graphql_cop(url: str, headers: Optional[List[str]] = None, caller: Optional[str] = None) -> ScannerResult:
            """Run GraphQL-Cop checks (gated, redacted)."""
            self.verify_caller("run_graphql_cop", caller)
            self.validate_url(url)
            import shutil, os
            exe = shutil.which("graphql-cop") or shutil.which("graphqlcop")
            if exe:
                cmd = [exe, "-t", url]
            else:
                script = "/opt/graphql-cop/graphql-cop.py" if os.path.exists("/opt/graphql-cop/graphql-cop.py") else "/opt/graphql-cop/graphql-cop/graphql-cop.py"
                cmd = ["python3", script, "-t", url]
            safe_headers = _safe_headers(headers)
            if safe_headers and url.lower().startswith("https://"):
                return ScannerResult(tool="graphql-cop", target=url, findings=[], inconclusive=True, raw_output="graphql-cop header injection via argv disabled for secret safety; https header injection requires tool-native secure header support")
            async def _run(_proxy, env):
                res = await self._scan("graphql-cop", url, cmd, 180, parse_graphql_tool, env=env)
                raw = (res.raw_output or "").lower()
                if not res.findings and "does not seem to be running graphql" in raw:
                    res.inconclusive = True
                return res
            return await _with_header_proxy(safe_headers, None, _run)

        @self.mcp.tool()
        async def run_inql(url: str, headers: Optional[List[str]] = None, caller: Optional[str] = None) -> ScannerResult:
            """Run InQL introspection/enumeration (gated, redacted)."""
            self.verify_caller("run_inql", caller)
            self.validate_url(url)
            import shutil
            exe = shutil.which("inql")
            import tempfile, os
            out_dir = tempfile.mkdtemp(prefix="inql_")
            cmd = [exe, "-t", url, "-o", out_dir] if exe else ["python3", "-m", "inql", "-t", url, "-o", out_dir]
            safe_headers = _safe_headers(headers)
            if safe_headers and url.lower().startswith("https://"):
                return ScannerResult(tool="inql", target=url, findings=[], inconclusive=True, raw_output="inql header injection via argv disabled for secret safety; https header injection requires tool-native secure header support")
            async def _run(_proxy, env):
                try:
                    res = await self._scan("inql", url, cmd, 180, parse_graphql_tool, env=env)
                    raw = (res.raw_output or "").lower()
                    if "usage: inql" in raw and "traceback" not in raw and not res.findings:
                        res.inconclusive = True
                    # inql can throw internal traceback when endpoint is not graphql; treat as inconclusive, not vuln finding.
                    if not res.inconclusive and ("json object must be str" in raw or "unsupported method ('post')" in raw or "http error 501" in raw):
                        # endpoint likely not graphql/introspection-capable for inql mode
                        res.inconclusive = True
                        res.findings = []
                    return res
                finally:
                    try:
                        import shutil as _sh
                        _sh.rmtree(out_dir, ignore_errors=True)
                    except Exception:
                        pass
            return await _with_header_proxy(safe_headers, None, _run)

        @self.mcp.tool()
        async def run_clairvoyance(url: str, headers: Optional[List[str]] = None, caller: Optional[str] = None) -> ScannerResult:
            """Run Clairvoyance GraphQL schema reconstruction (gated, redacted)."""
            self.verify_caller("run_clairvoyance", caller)
            self.validate_url(url)
            import shutil, tempfile, os, json as _json, asyncio
            out_fd, out_path = tempfile.mkstemp(prefix="clairvoyance_", suffix=".json")
            os.close(out_fd)
            try:
                os.remove(out_path)
            except OSError:
                pass
            exe = shutil.which("clairvoyance")
            # quick probe to avoid long hangs on non-GraphQL endpoints
            try:
                async with httpx.AsyncClient(timeout=8.0, follow_redirects=False, verify=False) as client:
                    probe = await client.post(url, json={"query": "{__typename}"}, headers={"Accept":"application/json"})
                    body = (probe.text or "").lower()
                    if probe.status_code >= 500 or ("graphql" not in body and "__typename" not in body and "errors" not in body and "data" not in body):
                        return ScannerResult(tool="clairvoyance", target=url, findings=[], inconclusive=True, raw_output=f"clairvoyance probe: endpoint does not appear GraphQL (status={probe.status_code})")
            except Exception as e:
                return ScannerResult(tool="clairvoyance", target=url, findings=[], inconclusive=True, raw_output=f"clairvoyance probe error: {type(e).__name__}")
            # clairvoyance needs a wordlist; use small embedded fallback if system wordlists absent.
            wordlists = ["/usr/share/seclists/Discovery/Web-Content/common.txt", "/usr/share/wordlists/dirb/common.txt"]
            wl = next((w for w in wordlists if os.path.exists(w)), None)
            tmp_wl = None
            if not wl:
                fd, tmp_wl = tempfile.mkstemp(prefix="clairvoyance_wl_", suffix=".txt")
                os.write(fd, b"id\nname\nemail\nuser\nusers\nadmin\nquery\nmutation\nnode\n")
                os.close(fd)
                wl = tmp_wl
            cmd = [exe or "python3", url, "-o", out_path]
            if not exe:
                cmd = ["python3", "-m", "clairvoyance", url, "-o", out_path]
            if wl:
                cmd += ["-w", wl]
            cmd += ["-p", "slow"]
            safe_headers = _safe_headers(headers)
            if safe_headers and url.lower().startswith("https://"):
                try:
                    if tmp_wl and os.path.exists(tmp_wl): os.remove(tmp_wl)
                except Exception: pass
                return ScannerResult(tool="clairvoyance", target=url, findings=[], inconclusive=True, raw_output="clairvoyance header injection via argv disabled for secret safety; https header injection requires tool-native secure header support")
            async def _run(_proxy, env):
                try:
                    res = await asyncio.wait_for(self._scan("clairvoyance", url, cmd, 60, parse_graphql_tool, env=env), timeout=75)
                except asyncio.TimeoutError:
                    res = ScannerResult(tool="clairvoyance", target=url, findings=[], inconclusive=True, raw_output="clairvoyance timed out")
                raw = (res.raw_output or "").lower()
                if "usage: clairvoyance" in raw and not res.findings:
                    res.inconclusive = True
                if "timed out" in raw and not res.findings:
                    res.inconclusive = True
                try:
                    if os.path.exists(out_path):
                        with open(out_path, "r", encoding="utf-8", errors="replace") as f:
                            txt = f.read(200000)
                        if txt.strip():
                            from .common.redaction import redact_text
                            res.raw_output = (res.raw_output or "") + "\n[clairvoyance_schema_redacted]\n" + redact_text(txt[:20000])
                        os.remove(out_path)
                except Exception:
                    pass
                try:
                    if tmp_wl and os.path.exists(tmp_wl):
                        os.remove(tmp_wl)
                except Exception:
                    pass
                return res
            try:
                return await _with_header_proxy(safe_headers, None, _run)
            finally:
                try:
                    if tmp_wl and os.path.exists(tmp_wl):
                        os.remove(tmp_wl)
                except Exception:
                    pass

        @self.mcp.tool()
        async def run_nosqlmap(url: str, headers: Optional[List[str]] = None, caller: Optional[str] = None) -> ScannerResult:
            """Run bounded NoSQLi checks (gated, redacted). Falls back to HTTP harness when NoSQLMap CLI is unusable."""
            self.verify_caller("run_nosqlmap", caller)
            self.validate_url(url)
            import shutil, os, asyncio
            safe_headers = _safe_headers(headers)
            if safe_headers and url.lower().startswith("https://"):
                return ScannerResult(tool="nosqlmap", target=url, findings=[], inconclusive=True, raw_output="nosqlmap header injection via argv disabled for secret safety; https header injection requires tool-native secure header support")
            exe = shutil.which("nosqlmap") or shutil.which("NoSQLMap")
            script = "/opt/NoSQLMap/nosqlmap.py"
            use_cli = False
            if exe:
                cmd = [exe, "--url", url]
                use_cli = True
            elif os.path.exists(script):
                # NoSQLMap upstream is py2/interactive; probe usability.
                probe = await self.run_tool(["python3", script, "--help"], timeout=15)
                combined = (probe.get("stdout") or "") + "\n" + (probe.get("stderr") or "") + "\n" + (probe.get("error") or "")
                if probe.get("success") and "usage" in combined.lower() and "syntaxerror" not in combined.lower():
                    cmd = ["python3", script, "--url", url]
                    use_cli = True
                else:
                    cmd = None
            else:
                cmd = None
            if use_cli and cmd:
                async def _run(_proxy, env):
                    return await self._scan("nosqlmap", url, cmd, 300, parse_nosqlmap, env=env)
                return await _with_header_proxy(safe_headers, None, _run)

            # Bounded HTTP NoSQLi harness fallback (non-destructive, no shelling to broken CLI).
            payloads = ['{"$ne":1}', '{"$gt":""}', '{"$regex":".*"}', "' || '1'=='1"]
            findings = []
            raw_lines = []
            async def _probe(_proxy, env):
                try:
                    async with httpx.AsyncClient(timeout=10.0, follow_redirects=False, verify=False) as client:
                        base_headers = {}
                        for h in safe_headers or []:
                            if ":" in h:
                                k, v = h.split(":", 1)
                                base_headers[k.strip()] = v.strip()
                        base_headers.update({k: v for k, v in (env or {}).items() if k.lower().startswith("x-")})
                        for p in payloads:
                            sep = "&" if "?" in url else "?"
                            test_url = f"{url}{sep}q={p}"
                            try:
                                r = await client.get(test_url, headers=base_headers)
                                body = (r.text or "")[:2000].lower()
                                line = f"payload={p} status={r.status_code} len={len(r.text or '')}"
                                raw_lines.append(line)
                                if r.status_code >= 500 or any(x in body for x in ["mongo", "bson", "syntaxerror", "pymongo", "nosql", "operator"]):
                                    findings.append(f"nosqli-signal payload={p} status={r.status_code}")
                            except Exception as e:
                                raw_lines.append(f"payload={p} error={type(e).__name__}")
                except Exception as e:
                    return ScannerResult(tool="nosqlmap", target=url, findings=[], inconclusive=True, raw_output=f"nosqli harness error: {type(e).__name__}")
                inconclusive = (len(findings) == 0 and (len(raw_lines) == 0 or all("error=" in ln.lower() for ln in raw_lines)))
                return ScannerResult(tool="nosqlmap", target=url, findings=findings[:20], inconclusive=inconclusive, raw_output=_redact_raw_output("\n".join(raw_lines)[:8000]))
            return await _with_header_proxy(safe_headers, None, _probe)

        @self.mcp.tool()
        async def run_testssl(url: str, headers: Optional[List[str]] = None, caller: Optional[str] = None) -> ScannerResult:
            """Run testssl.sh TLS checks (gated, redacted)."""
            self.verify_caller("run_testssl", caller)
            self.validate_url(url)
            import shutil
            exe = shutil.which("testssl.sh") or shutil.which("testssl")
            if not exe:
                return ScannerResult(tool="testssl", target=url, findings=[], inconclusive=True, raw_output="testssl binary not found")
            cmd = [exe, "--warnings", "off", "--color", "0", "--fast", "--connect-timeout", "5", "--openssl-timeout", "5", url]
            safe_headers = _safe_headers(headers)
            if safe_headers and url.lower().startswith("https://"):
                return ScannerResult(tool="testssl", target=url, findings=[], inconclusive=True, raw_output="testssl header injection not supported for TLS wrapper; run without secret headers")
            async def _run(_proxy, env):
                res = await self._scan("testssl", url, cmd, 300, parse_testssl, env=env)
                raw = (res.raw_output or "").lower()
                if not res.findings and any(x in raw for x in ["can't connect", "unable to open a socket", "tcp connect problem", "fatal error:"]):
                    res.inconclusive = True
                return res
            return await _with_header_proxy(safe_headers, None, _run)

        @self.mcp.tool()
        async def run_sslyze(url: str, headers: Optional[List[str]] = None, caller: Optional[str] = None) -> ScannerResult:
            """Run sslyze TLS checks (gated, redacted)."""
            self.verify_caller("run_sslyze", caller)
            self.validate_url(url)
            import shutil
            exe = shutil.which("sslyze")
            if not exe:
                return ScannerResult(tool="sslyze", target=url, findings=[], inconclusive=True, raw_output="sslyze binary not found")
            cmd = [exe, "--json_out=-", url]
            safe_headers = _safe_headers(headers)
            if safe_headers and url.lower().startswith("https://"):
                return ScannerResult(tool="sslyze", target=url, findings=[], inconclusive=True, raw_output="sslyze header injection not supported for TLS wrapper; run without secret headers")
            async def _run(_proxy, env):
                return await self._scan("sslyze", url, cmd, 300, parse_sslyze, env=env)
            return await _with_header_proxy(safe_headers, None, _run)


# --- P1 parsers ---

def parse_schemathesis(combined: str) -> List[str]:
    findings = []
    for line in combined.splitlines():
        low = line.lower()
        if any(x in low for x in ("failure", "error", "traceback", "schema error", "not found", "5xx")) and len(line.strip()) < 400:
            findings.append(line.strip())
    seen = set()
    return [f for f in findings if not (f in seen or seen.add(f))][:50]


def parse_graphql_tool(combined: str) -> List[str]:
    findings = []
    for line in combined.splitlines():
        s = line.strip()
        if not s:
            continue
        low = s.lower()
        if any(x in low for x in ("[+]", "vulnerab", "injection", "introspection", "exposed", "enabled", "batching", "dos", "csrf")):
            findings.append(s[:500])
    seen = set()
    return [f for f in findings if not (f in seen or seen.add(f))][:100]


def parse_nosqlmap(combined: str) -> List[str]:
    findings = []
    for line in combined.splitlines():
        s = line.strip()
        low = s.lower()
        if any(x in low for x in ("vulnerab", "inject", "mongo", "error", "successful")) and "not vulnerable" not in low:
            findings.append(s[:500])
    seen = set()
    return [f for f in findings if not (f in seen or seen.add(f))][:100]


def parse_testssl(combined: str) -> List[str]:
    findings = []
    for line in combined.splitlines():
        s = line.strip()
        if not s:
            continue
        low = s.lower()
        if any(x in low for x in ("vulnerab", "critical", "high", "medium", "weak", "expired", "not ok", "vuln", "cve-")):
            findings.append(s[:500])
    seen = set()
    return [f for f in findings if not (f in seen or seen.add(f))][:200]


def parse_sslyze(combined: str) -> List[str]:
    findings = []
    for line in combined.splitlines():
        s = line.strip()
        low = s.lower()
        if any(x in low for x in ("vulnerab", "not supported", "weak", "insecure", "error", "rejected", "is vulnerable")) and "ok" not in low:
            findings.append(s[:500])
    seen = set()
    return [f for f in findings if not (f in seen or seen.add(f))][:200]


if __name__ == "__main__":
    server = WebToolsServer()
    server.mcp.run()
