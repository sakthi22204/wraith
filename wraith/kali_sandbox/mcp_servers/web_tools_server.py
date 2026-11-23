"""Phase 1.9 scanner toolkit: eight web scanners exposed as gated MCP tools.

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
from typing import Callable, List, Optional, Tuple
from .common.base_server import BaseSecurityServer
from .common.parsers import ScannerResult
from .common.redaction import redact_headers, REDACTED

_SENSITIVE_OUT_RE = re.compile(r"(?i)(authorization|cookie|set-cookie|x-api-key|x-csrf-token|proxy-authorization|bearer\s+[a-z0-9._\-]+|password|secret|token|session)")


def _redact_raw_output(text: Optional[str]) -> Optional[str]:
    if not isinstance(text, str) or not text:
        return text
    redacted = re.sub(r"(?im)^(authorization|cookie|set-cookie|x-api-key|x-csrf-token|proxy-authorization):\s*.*$", r"\1: [REDACTED]", text)
    redacted = re.sub(r"(?i)\b(bearer)\s+[A-Za-z0-9._\-]+", r"\1 [REDACTED]", redacted)
    redacted = re.sub(r"(?i)\b(api[_-]?key|token|secret|password|passwd|session|csrf)[\"'=:\s]+[^\s,;\"']+", r"\1=[REDACTED]", redacted)
    if len(redacted) > 8000:
        redacted = redacted[:8000] + "...[TRUNCATED]"
    return redacted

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


class WebToolsServer(BaseSecurityServer):
    def __init__(self):
        super().__init__("Web Tools Server")
        self.setup_tools()

    async def _scan(self, tool: str, target: str, cmd: List[str],
                    timeout: int, parser, verdict: Optional[Tuple[str, ...]] = None,
                    verdict_parser: Optional[Callable[[str], bool]] = None,
                    inconclusive_parser: Optional[Callable[[str], bool]] = None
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
        res = await self.run_tool(cmd, timeout=timeout)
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
            if headers:
                safe = [h for h in headers if h and "\n" not in h and "\r" not in h]
                if safe:
                    cmd.extend(["--headers", "\n".join(safe)])
            return await self._scan(
                "arjun", url, cmd, ARJUN_TIMEOUT_SECONDS,
                parse_arjun,
                verdict=("Parameters found:", "Found parameters:",
                         "No parameters were discovered", "parameter detected:"))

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
            for h in (headers or []):
                if h and "\n" not in h and "\r" not in h:
                    cmd.extend(["-H", h])
            for c in (cookies or []):
                if c and "\n" not in c and "\r" not in c:
                    cmd.extend(["--cookies", c])
            return await self._scan(
                "dalfox", url, cmd,
                DALFOX_TIMEOUT_SECONDS, parse_dalfox,
                verdict=DALFOX_VERDICT_MARKERS,
                verdict_parser=dalfox_reached_verdict,
                inconclusive_parser=dalfox_is_inconclusive)

        @self.mcp.tool()
        async def run_domscan(url: str, headers: Optional[List[str]] = None, caller: Optional[str] = None) -> ScannerResult:
            self.verify_caller("run_domscan", caller)
            self.validate_url(url)
            cmd = ["node", DOMSCAN_SCRIPT, url, "--headless", "--nosandbox", "--guessParameters"]
            cookie_pairs = []
            for h in (headers or []):
                if not h or ":" not in h or "\n" in h or "\r" in h:
                    continue
                name, value = h.split(":", 1)
                if name.strip().lower() == "cookie":
                    cookie_pairs.extend([p.strip() for p in value.split(";") if p.strip() and "=" in p])
            for c in cookie_pairs:
                cmd.extend(["-c", c])
            non_cookie_headers = [h for h in (headers or []) if h and ":" in h and h.split(":",1)[0].strip().lower() != "cookie"]
            if non_cookie_headers:
                return ScannerResult(tool="domscan", target=url, findings=[], inconclusive=True,
                                     raw_output="domscan supports cookie auth but not arbitrary HTTP headers; pass Cookie header or use browser probe")
            return await self._scan(
                "domscan", url, cmd,
                DOMSCAN_TIMEOUT_SECONDS, parse_domscan,
                verdict=DOMSCAN_VERDICT_MARKERS)

        @self.mcp.tool()
        async def run_domdig(url: str, headers: Optional[List[str]] = None, caller: Optional[str] = None) -> ScannerResult:
            self.verify_caller("run_domdig", caller)
            self.validate_url(url)
            cmd = ["node", DOMDIG_SCRIPT, url, "-J", "-q", "-x", "5"]
            for h in (headers or []):
                if not h or ":" not in h or "\n" in h or "\r" in h:
                    continue
                name, value = h.split(":", 1)
                n = name.strip().lower()
                v = value.strip()
                if not v:
                    continue
                if n == "cookie":
                    for p in [x.strip() for x in v.split(";") if x.strip()]:
                        if "=" in p:
                            cmd.extend(["-c", p])
                else:
                    cmd.extend(["-E", f"{name.strip()}={v}"])
            return await self._scan(
                "domdig", url, cmd,
                DOMDIG_TIMEOUT_SECONDS, parse_domdig,
                verdict_parser=domdig_reached_verdict)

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
            if headers:
                safe = [h for h in headers if h and "\n" not in h and "\r" not in h]
                if safe:
                    cmd.extend(["--headers", json.dumps({h.split(":",1)[0].strip(): h.split(":",1)[1].strip() for h in safe if ":" in h})])
            return await self._scan(
                "corsy", url, cmd,
                CORSY_TIMEOUT_SECONDS, parse_corsy)

        @self.mcp.tool()
        async def run_ffuf(url: str, wordlist: str = "/usr/share/seclists/Discovery/Web-Content/common.txt",
                           headers: Optional[List[str]] = None, caller: Optional[str] = None) -> ScannerResult:
            self.verify_caller("run_ffuf", caller)
            self.validate_url(url)
            if "FUZZ" not in url:
                return ScannerResult(tool="ffuf", target=url, findings=[], inconclusive=True,
                                     raw_output="ffuf requires FUZZ placeholder in url")
            cmd = ["ffuf", "-u", url, "-w", wordlist, "-of", "json", "-s", "-mc", "200,201,204,301,302,307,401,403,405,500"]
            for h in (headers or []):
                if h and "\n" not in h and "\r" not in h:
                    cmd.extend(["-H", h])
            return await self._scan("ffuf", url, cmd, FFUF_TIMEOUT_SECONDS, parse_ffuf,
                                    verdict=("results", "url", "status"))

        @self.mcp.tool()
        async def run_feroxbuster(url: str, wordlist: str = "/usr/share/seclists/Discovery/Web-Content/common.txt",
                                  headers: Optional[List[str]] = None, cookies: Optional[List[str]] = None,
                                  caller: Optional[str] = None) -> ScannerResult:
            self.verify_caller("run_feroxbuster", caller)
            self.validate_url(url)
            cmd = ["feroxbuster", "-u", url, "-w", wordlist, "--silent", "--json", "-k", "-n"]
            for h in (headers or []):
                if h and "\n" not in h and "\r" not in h:
                    cmd.extend(["-H", h])
            for c in (cookies or []):
                if c and "\n" not in c and "\r" not in c:
                    cmd.extend(["-b", c])
            return await self._scan("feroxbuster", url, cmd, FEROXBUSTER_TIMEOUT_SECONDS, parse_feroxbuster,
                                    verdict=("\"type\":\"response\"", "status", "url"))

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
            for h in (headers or []):
                if h and "\n" not in h and "\r" not in h:
                    cmd.extend(["-H", h])
            if cookie and "\n" not in cookie and "\r" not in cookie:
                cmd.extend(["--cookie", cookie])
            return await self._scan(
                "commix", url, cmd, COMMIX_TIMEOUT_SECONDS, parse_commix,
                verdict=COMMIX_VULNERABLE_MARKERS + COMMIX_NOT_MARKERS)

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
            for h in (headers or []):
                if h and "\n" not in h and "\r" not in h:
                    cmd.extend(["-H", h])
            if cookie and "\n" not in cookie and "\r" not in cookie:
                cmd.extend(["--cookie", cookie])
            return await self._scan(
                "ghauri", url, cmd, GHAURI_TIMEOUT_SECONDS, parse_ghauri,
                verdict=GHAURI_NOT_MARKERS + GHAURI_VULN_MARKERS)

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
            cmd = ["python3", JWT_SCRIPT, token]
            if mode == "er":
                cmd.extend(["-M", "er"])
            elif mode == "key":
                cmd.extend(["-X", "k", "-pk", pubkey])
            else:
                cmd.extend(["-X", {"alg": "a", "none": "n"}[mode]])
            cmd.extend(["-t", target, "-rh", f"Authorization: Bearer {token}"])
            return await self._scan(
                "jwt_tool", target, cmd, JWT_TIMEOUT_SECONDS, parse_jwt_tool)

        @self.mcp.tool()
        async def run_nikto(url: str, headers: Optional[List[str]] = None, caller: Optional[str] = None) -> ScannerResult:
            """Web server scan with Nikto.

            Returns every `+` observation line (server header, interesting
            files, OSVDB items, CVEs). Can be slow; the run is capped with
            `-maxtime` and the verdict is tri-state like the other scanners.
            Gated on scope and a signed grant.
            """
            self.verify_caller("run_nikto", caller)
            self.validate_url(url)
            cmd = ["nikto", "-h", url, "-nointeractive", "-maxtime", "300s"]
            for h in (headers or []):
                if h and "\n" not in h and "\r" not in h and ":" in h:
                    cmd.extend(["-Add-header", h])
            return await self._scan("nikto", url, cmd, NIKTO_TIMEOUT_SECONDS, parse_nikto,
                                    verdict=NIKTO_VERDICT_MARKERS)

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
            if headers:
                safe = [h for h in headers if h and "\n" not in h and "\r" not in h]
                if safe:
                    cmd.extend(["--headers"])
                    cmd.append("\n".join(safe))
            return await self._scan("xsstrike", url, cmd,
                                    XSSTRIKE_TIMEOUT_SECONDS, parse_xsstrike)


if __name__ == "__main__":
    server = WebToolsServer()
    server.mcp.run()