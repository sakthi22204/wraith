import enum
import re
from typing import List, Optional
from urllib.parse import urlsplit
from .common.base_server import BaseSecurityServer
from .common.parsers import SQLMapResult


from .common.redaction import redact_text as _redact_tool_output

class SQLMapMethod(str, enum.Enum):
    GET = "GET"
    POST = "POST"

# At --risk=2 --level=3 sqlmap walks a large technique/DBMS matrix per parameter
# and does not reach a verdict inside 10 minutes on ordinary targets, so the old
# 600s ceiling expired before it printed anything. Raising the ceiling is what
# lets the verdict path run at all; the inconclusive path below is what keeps a
# run that *still* times out from being read as a clean result.
SQLMAP_TIMEOUT_SECONDS = 1800

# sqlmap's own conclusion lines. Both directions are needed: the positive marker
# on its own cannot tell "found injection" apart from "scanned, found nothing",
# so a quiet run used to be reported as vulnerable=False.
SQLMAP_VULNERABLE_MARKERS = ("is vulnerable",)
SQLMAP_NOT_VULNERABLE_MARKERS = (
    "does not seem to be injectable",
    "do not appear to be injectable",
)

class SQLMapServer(BaseSecurityServer):
    def __init__(self):
        super().__init__("SQLMap Server")
        self.setup_tools()

    @staticmethod
    def _host_from_url(url: str) -> str:
        p = urlsplit(url)
        host = p.hostname or "localhost"
        if p.port:
            return f"{host}:{p.port}"
        return host

    def setup_tools(self):
        @self.mcp.tool()
        async def run_sqlmap(url: str, param: Optional[str] = None, method: str = "GET", data: Optional[str] = None,
                             headers: Optional[List[str]] = None, cookie: Optional[str] = None,
                             csrf_token: Optional[str] = None, csrf_url: Optional[str] = None,
                             caller: Optional[str] = None) -> SQLMapResult:
            """Run SQLMap against a target URL."""
            self.verify_caller("run_sqlmap", caller)
            # sqlmap takes a full URL, which legitimately carries a query string
            # (?id=1&x=2). `validate_target` rejects those characters, so using
            # it here would refuse real targets; the URL-safe validator is the
            # one that admits an opaque query while still refusing shell-shaped
            # input.
            self.validate_url(url)

            cmd = ["sqlmap", "-u", url, "--batch", "--risk=2", "--level=3"]
            if param:
                cmd.extend(["-p", param])
            if method == SQLMapMethod.POST:
                cmd.extend(["--method", "POST"])
            if data:
                cmd.extend(["--data", data])

            import os, tempfile, stat
            req_file = None
            safe_headers = [h for h in (headers or []) if h and "\n" not in h and "\r" not in h and ":" in h]
            safe_cookie = cookie if (cookie and "\n" not in cookie and "\r" not in cookie) else None
            safe_csrf = csrf_token if (csrf_token and "\n" not in csrf_token and "\r" not in csrf_token) else None
            if safe_csrf:
                cmd.extend(["--csrf-token", safe_csrf])
            if csrf_url:
                self.validate_url(csrf_url)
                cmd.extend(["--csrf-url", csrf_url])

            # Secrets must not appear in argv (visible via /proc/<pid>/cmdline).
            # sqlmap supports -r for request files and --headers for a single blob;
            # prefer a 0600 request file when headers/cookie are present.
            if safe_headers or safe_cookie:
                body = data or ""
                lines = [f"{method.upper()} {url} HTTP/1.1", f"Host: {self._host_from_url(url)}"]
                for h in safe_headers:
                    if h.lower().startswith("cookie:"):
                        # normalize into Cookie header below
                        safe_cookie = (safe_cookie + "; " if safe_cookie else "") + h.split(":",1)[1].strip()
                        continue
                    lines.append(h)
                if safe_cookie:
                    lines.append(f"Cookie: {safe_cookie}")
                lines.append("Content-Length: " + str(len(body.encode('utf-8')) if body else 0))
                lines.append("Connection: close")
                lines.append("")
                lines.append(body)
                fd, req_file = tempfile.mkstemp(prefix="sqlmap_req_", suffix=".txt")
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write("\n".join(lines))
                os.chmod(req_file, stat.S_IRUSR | stat.S_IWUSR)
                cmd = ["sqlmap", "-r", req_file, "--batch", "--risk=2", "--level=3"]
                if param:
                    cmd.extend(["-p", param])
                if safe_csrf:
                    cmd.extend(["--csrf-token", safe_csrf])
                if csrf_url:
                    cmd.extend(["--csrf-url", csrf_url])

            try:
                res = await self.run_tool(cmd, timeout=SQLMAP_TIMEOUT_SECONDS)
            finally:
                if req_file:
                    try:
                        os.unlink(req_file)
                    except OSError:
                        pass
            stdout = res["stdout"]

            # A run that timed out, or never started because the binary is absent,
            # leaves stdout empty. Deciding "not vulnerable" from that would turn
            # an infrastructure failure into a clean bill of health, so the
            # verdict stays None and the caller is told the answer is unknown.
            if not stdout.strip():
                return SQLMapResult(
                    target=url,
                    vulnerable=None,
                    inconclusive=True,
                    raw_output=_redact_tool_output(
                        res.get("error")
                        or res.get("stderr")
                        or "sqlmap produced no output, so it reached no verdict."
                    ),
                )

            # Deliberately NOT gated on res["success"]: sqlmap reports "not
            # vulnerable" with a non-zero exit while still printing the evidence,
            # so exit status says nothing about whether a verdict was reached.
            if any(marker in stdout for marker in SQLMAP_VULNERABLE_MARKERS):
                vulnerable: Optional[bool] = True
            elif any(marker in stdout for marker in SQLMAP_NOT_VULNERABLE_MARKERS):
                vulnerable = False
            else:
                # Output exists but no conclusion was printed: killed mid-scan, or
                # truncated before the summary. Still not a clean bill of health.
                vulnerable = None

            return SQLMapResult(
                target=url,
                vulnerable=vulnerable,
                inconclusive=vulnerable is None,
                raw_output=_redact_tool_output(stdout),
            )

if __name__ == "__main__":
    server = SQLMapServer()
    server.mcp.run()
