import asyncio
import fnmatch
import ipaddress
import re
import uuid
from datetime import datetime
from typing import Dict, List, Optional
from urllib.parse import urlparse, urlsplit
from fastapi import HTTPException
from .schemas import ReconRequest, ReconSessionStatus, ToolStatus, ToolResults, HostResult, EndpointResult, ParameterResult, ReconIdentity
from .tools.subfinder import SubfinderTool
from .tools.httpx_probe import HttpxProbeTool
from .tools.katana import KatanaTool
from .tools.naabu import NaabuTool
from .tools.dnsx import DnsxTool
from .tools.nmap import NmapTool
from .tools.tlsx import TlsxTool
from .tools.nuclei import NucleiTool
from .tools.gau import GauTool
from .tools.waybackurls import WaybackurlsTool
from .tools.ffuf import FfufTool
from .tools.kiterunner import KiterunnerTool
from .tools.linkfinder import LinkfinderTool
from .tools.secretfinder import SecretfinderTool
from .tools.trufflehog import TrufflehogTool
from .tools.gittools import GittoolsTool
from .tools.wpscan import WpscanTool
from .tools.cloud_enum import CloudEnumTool
from .tools.js_routes import JsRoutesTool
from .tools.base import host_from_domain, target_url
from .graph_client import graph_client
from .forms import extract_forms
from .scope_sync import ScopeReconciliationError, _scope_host, fetch_roe_rules, reconcile
from .config import settings
from .redaction import redact_text, redact_detail


def _authority_of(url: str) -> str:
    """`scheme://host:port` for a URL, or "" if it has no scheme.

    Used to aim a scan at the port something actually answered on. A tool given
    only a bare hostname probes port 80, so a service reachable solely on 3000 is
    never touched -- which is how a scanner can report a clean run against a
    target that is listening elsewhere.
    """
    if not url or "://" not in url:
        return ""
    try:
        parsed = urlsplit(url)
    except ValueError:
        return ""
    if not parsed.hostname:
        return ""
    return f"{parsed.scheme}://{parsed.netloc}"


def _is_static_asset(url: str) -> bool:
    """Does this URL point at a file served as a file, not a route?"""
    path = urlsplit(url).path.lower()
    return path.endswith((
        ".js", ".mjs", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg",
        ".ico", ".woff", ".woff2", ".ttf", ".eot", ".map", ".webp",
    ))


def _is_javascript_bundle(url: str) -> bool:
    """Does this URL point at a JavaScript bundle?

    Judged on the path, with the query string and fragment removed. Bundles are
    routinely served cache-busted ("/main.js?v=2", "/app.4f3a.js"), so a whole-URL
    suffix test misses them -- and a miss here is invisible, because the run
    simply proceeds without reading the one file that would have revealed the
    API surface.
    """
    try:
        path = urlparse(url or "").path
    except ValueError:
        return False
    return path.lower().endswith(".js")

class ReconOrchestrator:
    # Tools that send high-rate / brute-force traffic or aggressive scans
    # (port scans, fuzzing, crawlers, CMS scanners). A program's rules of
    # engagement typically cap request rate and forbid aggressive scanning, so
    # these are never run against real-world (non-local) targets.
    # nuclei runs vulnerability templates, which is active traffic against the
    # target. It is aggressive by that measure and stays out of the remote set
    # below, so a remote run marks it SKIPPED rather than dispatching it.
    AGGRESSIVE_TOOLS = {"naabu", "katana", "nmap", "ffuf", "kiterunner", "wpscan",
                        "gittools", "nuclei"}

    # Passive / light-touch tools that are safe against remote targets.
    # linkfinder and secretfinder are deliberately absent: with `-e` they follow
    # every script a page references, including third-party CDNs, which is
    # outside an exact-host program's scope. cloud_enum is absent for the same
    # reason: it probes cloud-storage bucket names derived from the keyword, not
    # the authorized host, so it reaches infrastructure the program never named.
    PASSIVE_REMOTE_TOOLS = {
        "subfinder", "httpx", "gau", "waybackurls",
        "dnsx", "tlsx", "trufflehog",
    }

    def __init__(self):
        self.sessions: Dict[str, ReconSessionStatus] = {}
        self.results: Dict[str, ToolResults] = {}
        self._session_tools: Dict[str, frozenset] = {}

        # Tools definitions
        self.subfinder = SubfinderTool()
        self.httpx_probe = HttpxProbeTool()
        self.katana = KatanaTool()
        self.naabu = NaabuTool()
        self.dnsx = DnsxTool()
        self.nmap = NmapTool()
        self.tlsx = TlsxTool()
        self.nuclei = NucleiTool()
        self.gau = GauTool()
        self.waybackurls = WaybackurlsTool()
        self.ffuf = FfufTool()
        self.kiterunner = KiterunnerTool()
        self.linkfinder = LinkfinderTool()
        self.secretfinder = SecretfinderTool()
        self.trufflehog = TrufflehogTool()
        self.gittools = GittoolsTool()
        self.wpscan = WpscanTool()
        self.cloud_enum = CloudEnumTool()
        # Not in self.tools: it has no place in the always-run base set, because
        # it is only worth running once something has shown there is a JavaScript
        # bundle to read. It is scheduled by the conditional trigger instead.
        self.js_routes = JsRoutesTool()

        # Fully implemented real tools activated and wired up
        self.tools = [
            self.subfinder, self.httpx_probe, self.katana, self.naabu,
            self.dnsx, self.nmap, self.tlsx, self.gau, self.waybackurls,
            self.ffuf, self.nuclei,
            self.kiterunner,
            self.linkfinder,
            self.secretfinder,
            self.trufflehog,
            self.gittools,
            self.wpscan, self.cloud_enum
        ]

        self.semaphore = asyncio.Semaphore(10)  # Concurrency limit
        self.running_tasks: Dict[str, List[asyncio.Task]] = {}
        self._session_tasks: Dict[str, asyncio.Task] = {}
        self._session_graph_ids: Dict[str, str] = {}
        self._finalized_sessions: set = set()
        self._heartbeat_tasks: Dict[str, asyncio.Task] = {}

        # Per-session ROE aggressive permission: the ROE rule patterns under
        # which a remote target may be scanned with aggressive tools (vuln
        # templates, port scans, brute-force crawlers). Empty for a session
        # means no remote target is aggressive-exempt, which keeps the ROE gate
        # closed for every program that has not explicitly opted in. See
        # _aggressive_allowed.
        self._aggressive_rules: Dict[str, List[str]] = {}

        # Per-session, per-domain serialization for tools that declare
        # `serialize_per_target`, plus the URL sets those tools have already
        # covered this session. See _run_tool: a scanner that fans out across
        # every discovered route is safe once and dangerous when several passes
        # overlap, and the trigger that schedules those passes has no way to
        # know another one is still running.
        self._target_locks: Dict[str, asyncio.Lock] = {}
        self._scanned_urls: Dict[str, set] = {}
        self._auth: Dict[str, Optional[AuthConfig]] = {}
        self._identities: Dict[str, List[ReconIdentity]] = {}

        # Passes that have been scheduled but have not started yet, keyed
        # `session:tool:target`. See the nuclei trigger: every tool that widens
        # the surface schedules another pass while the previous one may still
        # be running, and without this the passes stack -- each one waiting on
        # the per-target lock, each one added to the session's status table as
        # a ghost entry the progress bar counts forever. A pending pass is
        # coalesced (its route set is folded into the pass that will run), and
        # the key is discarded when the pass actually starts.
        self._pending_passes: set = set()

    @staticmethod
    def _is_local_target(domain: str) -> bool:
        host = domain.rsplit(":", 1)[0]
        if host == "localhost" or "_" in host or host.endswith(".local"):
            return True
        try:
            return ipaddress.ip_address(host).is_private
        except ValueError:
            return False

    def _aggressive_allowed(self, session_id: str, domain: str) -> bool:
        """May aggressive tools target ``domain`` this session?

        Local targets always qualify. For remote targets, most-specific matching
        ROE allow rule wins (exact > tighter wildcard > broader wildcard).
        """
        if self._is_local_target(domain):
            return True
        rules = self._aggressive_rules.get(session_id) or []
        if not rules:
            return False
        norm = self.normalize_domain(host_from_domain(domain) or domain)
        best = None
        best_key = None
        for rule in rules:
            pattern = self.normalize_domain((rule.get("pattern") or "").strip().lower())
            if not pattern or not self._scope_matches_any(norm, [pattern]):
                continue
            exact = pattern == norm
            key = (1 if exact else 0, -pattern.count("*"), len(pattern))
            if best_key is None or key > best_key:
                best_key = key
                best = rule
        return bool(best and best.get("allow_aggressive"))

    async def run_session(self, session_id: str, investigation_id: str, domains: List[str]):
        self._start_heartbeat(session_id)
        try:
            await self._run_session_body(session_id, investigation_id, domains)
        except asyncio.CancelledError:
            await self._finalize_abnormal_session(session_id, "cancelled")
            raise
        except Exception as e:
            print(f"Recon session {session_id} aborted: {type(e).__name__}: {redact_text(e)}")
            await self._finalize_abnormal_session(session_id, "failed")
            raise
        finally:
            self._stop_heartbeat(session_id)

    async def _finalize_abnormal_session(self, session_id: str, status: str):
        session = self.sessions.get(session_id)
        if session is None or session_id in self._finalized_sessions:
            return
        if session.status not in ("accepted", "running"):
            return
        self._stop_heartbeat(session_id)
        graph_session_id = self._session_graph_ids.get(session_id)
        session.status = status
        for key, value in list(session.tool_statuses.items()):
            if value in (ToolStatus.WAITING, ToolStatus.PENDING, ToolStatus.RUNNING, ToolStatus.RETRYING):
                session.tool_statuses[key] = ToolStatus.CANCELLED if status == "cancelled" else ToolStatus.FAILED
        session.current_tool = None
        session.progress = 100.0
        session.logs.append(
            f"[{datetime.utcnow().strftime('%H:%M:%S')}] Recon session ended with status: {status}."
        )
        await self._persist_terminal_state(session_id, session)
        if graph_session_id:
            try:
                await graph_client.update_scan_session(graph_session_id, status)
            except Exception as e:
                print(f"Failed to update scan session status in graph_db: {type(e).__name__}: {redact_text(e)}")

    def _session_tool_results(self, session_id: str) -> dict:
        session = self.sessions.get(session_id)
        results = self.results.get(session_id, ToolResults())
        return {
            "hosts_found": len(results.hosts),
            "ports_found": len(results.ports),
            "endpoints_found": len(results.endpoints),
            "tool_statuses": {k: v.value for k, v in session.tool_statuses.items()} if session else {},
            "progress": session.progress if session else 0.0,
            "current_tool": session.current_tool if session else None,
            "logs": session.logs if session else [],
        }

    async def _run_session_body(self, session_id: str, investigation_id: str, domains: List[str]):
        session = self.sessions[session_id]
        session.status = "running"
        session.logs.append(f"[{datetime.utcnow().strftime('%H:%M:%S')}] Automatic recon workflow started.")

        try:
            await graph_client.update_recon_session(session_id, "running")
        except Exception as e:
            print(f"Failed to update recon session {session_id} to running: {type(e).__name__}: {redact_text(e)}")

        graph_session_id = None
        # Register session in graph_db
        try:
            graph_session = await graph_client.create_scan_session(investigation_id)
            graph_session_id = graph_session["id"]
            self._session_graph_ids[session_id] = graph_session_id
        except Exception as e:
            print(f"Failed to register session in graph_db for session {session_id}: {type(e).__name__}: {redact_text(e)}")

        # Core base tools run initially.
        # dnsx and tlsx belong here: both are passive (DNS queries and a single
        # TLS handshake) and both are declared remote-safe in
        # PASSIVE_REMOTE_TOOLS, but they were absent from this list, so every
        # remote session left them WAITING and the graph received no hosts and
        # no ports at all. JS-dependent tools are intentionally not listed --
        # they are scheduled from the bundles that httpx/js_routes find.
        base_tools = [
            self.subfinder,
            self.naabu,
            self.httpx_probe,
            self.katana,
            self.gau,
            self.waybackurls,
            self.cloud_enum,
            self.dnsx,
            self.tlsx,
        ]
  

        queued_keys = set()
        running_tasks = []
        self.running_tasks[session_id] = running_tasks

        # Initialize WAITING status for all self.tools on domains (test expectations)
        for domain in domains:
            for tool in self.tools:
                tool_key = f"{tool.name}:{domain}"
                session.tool_statuses[tool_key] = ToolStatus.WAITING

        # Archive and cloud-asset tools cannot produce meaningful data for a
        # Docker-local service and can wait on external providers.
        for domain in domains:
            aggressive_ok = self._aggressive_allowed(session_id, domain)
            domain_base_tools = base_tools
            if self._is_local_target(domain):
                skipped_tools = {self.gau, self.waybackurls, self.cloud_enum}
                domain_base_tools = [tool for tool in base_tools if tool not in skipped_tools]
                for tool in skipped_tools:
                    tool_key = f"{tool.name}:{domain}"
                    session.tool_statuses[tool_key] = ToolStatus.SKIPPED
                    session.logs.append(
                        f"[{datetime.utcnow().strftime('%H:%M:%S')}] Skipping {tool.name} for Docker-local target {domain}."
                    )
            elif aggressive_ok:
                # Real-world target with an explicit ROE opt-in
                # (allow_aggressive=True covers this host). The full base set
                # runs, including naabu and katana; the permission is per-host,
                # so nothing about this branch is implicit.
                domain_base_tools = base_tools
            else:
                # Real-world target: honor the program's rules of engagement.
                # Only passive / light-touch tools are scheduled; aggressive
                # scanners are marked SKIPPED so conditional triggers can never
                # resurrect them later in the session.
                domain_base_tools = [tool for tool in base_tools if tool.name in self.PASSIVE_REMOTE_TOOLS]
                for tool in base_tools:
                    if tool.name in self.AGGRESSIVE_TOOLS or tool.name not in self.PASSIVE_REMOTE_TOOLS:
                        tool_key = f"{tool.name}:{domain}"
                        session.tool_statuses[tool_key] = ToolStatus.SKIPPED
                        session.logs.append(
                            f"[{datetime.utcnow().strftime('%H:%M:%S')}] Skipping {tool.name} for remote target {domain} (ROE: aggressive scanning / brute-force traffic not permitted)."
                        )
            selected = self._session_tools.get(session_id)
            if selected is not None:
                for tool in base_tools:
                    if tool.name in selected:
                        continue
                    tool_key = f"{tool.name}:{domain}"
                    session.tool_statuses[tool_key] = ToolStatus.SKIPPED
                    session.logs.append(
                        f"[{datetime.utcnow().strftime('%H:%M:%S')}] Skipping {tool.name} for {domain} (not requested by the session)."
                    )
                domain_base_tools = [tool for tool in domain_base_tools if tool.name in selected]
            for tool in domain_base_tools:

                tool_key = f"{tool.name}:{domain}"
                queued_keys.add(tool_key)

        # Launch base tools and track wrapper tasks
        identities = self._identities_for_session(session_id)
        legacy_auth_obj = self._auth.get(session_id)
        legacy_auth = legacy_auth_obj.dict() if hasattr(legacy_auth_obj, "dict") else legacy_auth_obj

        for domain in domains:
            stamp = datetime.utcnow().strftime('%H:%M:%S')
            self.sessions[session_id].logs.append(
                f"[{stamp}] Domain {domain} identities={ [i.label for i in identities] or (['default'] if legacy_auth and (legacy_auth.get('cookies') or legacy_auth.get('headers')) else []) }."
            )
            # Backward-compat DVWA seed for legacy single-auth sessions.
            if not identities:
                await self._seed_authenticated_dvwa(session_id, investigation_id, domain, legacy_auth)
            for ident in identities:
                await self._seed_authenticated_dvwa(session_id, investigation_id, domain, ident.model_dump())

            domain_base_tools = [
                tool for tool in base_tools
                if session.tool_statuses[f"{tool.name}:{domain}"] != ToolStatus.SKIPPED
            ]
            for tool in domain_base_tools:
                t = asyncio.create_task(self._run_tool(session_id, investigation_id, domain, tool, auth=None, identity_label=None))

                async def wait_and_trigger(task, t_tool, d_domain):
                    try:
                        success = await task
                        if success:
                            await self._evaluate_conditional_triggers(session_id, investigation_id, d_domain, t_tool, queued_keys, running_tasks)
                        return success
                    except Exception as e:
                        print(f"Task {t_tool.name} failed: {redact_text(e)}")
                        return False

                running_tasks.append(asyncio.create_task(wait_and_trigger(t, tool, domain)))

            # Authenticated passes: only tools that can carry auth; gau/wayback unauth-only.
            for ident in identities:
                ident_auth = ident.model_dump()
                for tool in domain_base_tools:
                    if not self._tool_supports_auth(tool):
                        continue
                    t = asyncio.create_task(
                        self._run_tool(session_id, investigation_id, domain, tool,
                                       auth=ident_auth, identity_label=ident.label)
                    )

                    async def wait_and_trigger_auth(task, t_tool, d_domain):
                        try:
                            success = await task
                            if success:
                                await self._evaluate_conditional_triggers(session_id, investigation_id, d_domain, t_tool, queued_keys, running_tasks)
                            return success
                        except Exception as e:
                            print(f"Task {t_tool.name} failed: {redact_text(e)}")
                            return False

                    running_tasks.append(asyncio.create_task(wait_and_trigger_auth(t, tool, domain)))

        # Wait until all queued tasks (including dynamically added ones) are complete
        while True:
            unfinished = [t for t in running_tasks if not t.done()]
            if not unfinished:
                break
            await asyncio.sleep(0.5)

        # Once all tools are completed, finish the session
        any_failed = False
        all_failed = True
        for t in running_tasks:
            try:
                res = t.result()
                if res is False:
                    any_failed = True
                else:
                    all_failed = False
            except Exception:
                any_failed = True

        if all_failed and len(running_tasks) > 0:
            session.status = "failed"
        elif any_failed:
            session.status = "partial"
        else:
            session.status = "completed"

        # Tools still WAITING never ran: they were neither in the base set nor
        # triggered. Reporting them as COMPLETED claimed work that did not
        # happen -- an nmap or ffuf that was withheld by the ROE gate showed up
        # as a successful scan, which is the same false confidence as grading a
        # blocked request as a confirmed finding. They are recorded as SKIPPED,
        # with a log line naming the tool, so the session report says what
        # actually executed.
        never_ran = [k for k, v in session.tool_statuses.items() if v == ToolStatus.WAITING]
        for k in never_ran:
            session.tool_statuses[k] = ToolStatus.SKIPPED
            session.logs.append(
                f"[{datetime.utcnow().strftime('%H:%M:%S')}] {k} was not scheduled "
                f"and did not run; recorded as skipped."
            )

        session.progress = 100.0
        session.current_tool = None

        # Deterministic post-recon validation (the LLM-free path).
        #
        # Recon records observations; the runner turns them into decided
        # findings. That last step used to happen only when a language model
        # picked a candidate, so a target whose vulnerability was an injection
        # the model did not choose stayed reported as clean. The generator and
        # the campaign are both deterministic, so the only thing missing was a
        # trigger. It is gated to local targets: this sends crafted payloads
        # (SQLi differentials, traversal, SSTI) and the aggressive-scanning
        # permission that covers remote hosts under an ROE does not extend to
        # exploitation.
        if any(self._is_local_target(d) for d in domains):
            await self._auto_validate_local(session_id, session, investigation_id, domains)

        session.logs.append(f"[{datetime.utcnow().strftime('%H:%M:%S')}] Automatic recon workflow finished with status: {session.status}")

        if graph_session_id:
            try:
                await graph_client.update_scan_session(graph_session_id, session.status)
            except Exception as e:
                print(f"Failed to update session status in graph_db: {type(e).__name__}: {redact_text(e)}")

        await self._persist_terminal_state(session_id, session)

    async def _persist_terminal_state(self, session_id: str, session: ReconSessionStatus):
        self._stop_heartbeat(session_id)
        tool_results = self._session_tool_results(session_id)
        max_attempts = 3
        delay = 2.0
        for attempt in range(1, max_attempts + 1):
            try:
                await graph_client.update_recon_session(session_id, session.status, tool_results)
                print(f"Successfully updated recon session {session_id} in graph_db on attempt {attempt}")
                break
            except Exception as e:
                if attempt == max_attempts:
                    import logging
                    logging.getLogger("recon_orchestrator").error(
                        f"CRITICAL ERROR: Failed to update recon session {session_id} in graph_db after {max_attempts} attempts: {type(e).__name__}: {redact_text(str(e))}"
                    )
                    try:
                        await graph_client.update_recon_session(session_id, session.status)
                    except Exception as fallback_error:
                        logging.getLogger("recon_orchestrator").error(
                            f"CRITICAL ERROR: Failed to persist terminal status for recon session {session_id}: "
                            f"{type(fallback_error).__name__}: {redact_text(str(fallback_error))}"
                        )
                else:
                    print(f"Failed to update recon session {session_id} in graph_db on attempt {attempt}/{max_attempts}: {type(e).__name__}: {redact_text(e)}. Retrying in {delay}s...")
                    await asyncio.sleep(delay)
                    delay *= 2
        self._finalized_sessions.add(session_id)
        self._session_tasks.pop(session_id, None)
        self.running_tasks.pop(session_id, None)
        self._session_graph_ids.pop(session_id, None)

    async def _persist_session_snapshot(self, session_id: str):
        session = self.sessions.get(session_id)
        if session is None or session_id in self._finalized_sessions or session.status not in ("accepted", "running"):
            return
        try:
            await graph_client.update_recon_session(session_id, "running", self._session_tool_results(session_id))
        except Exception as e:
            print(f"Failed to persist recon snapshot {session_id}: {type(e).__name__}: {redact_text(e)}")

    async def _heartbeat_session(self, session_id: str, interval: float = 15.0):
        try:
            while True:
                await asyncio.sleep(interval)
                session = self.sessions.get(session_id)
                if session is None or session_id in self._finalized_sessions or session.status not in ("accepted", "running"):
                    return
                await self._persist_session_snapshot(session_id)
        except asyncio.CancelledError:
            return
        except Exception as e:
            print(f"Heartbeat failed for {session_id}: {type(e).__name__}: {redact_text(e)}")

    def _start_heartbeat(self, session_id: str):
        task = self._heartbeat_tasks.get(session_id)
        if task is not None and not task.done():
            return
        self._heartbeat_tasks[session_id] = asyncio.create_task(self._heartbeat_session(session_id))

    def _stop_heartbeat(self, session_id: str):
        task = self._heartbeat_tasks.pop(session_id, None)
        if task is not None:
            task.cancel()

    @staticmethod
    def _explicit_authority(domain: str) -> str:
        """``scheme://host:port`` only when the caller named a port, else "".

        A bare ``juice_shop`` target means "the service on the default port" to
        tools that want the whole host (linkfinder reads every bundle on it),
        so it must not be narrowed. A target that *is* an authority
        (``http://juice_shop:3000``) names one port, and a scan aimed there must
        not receive routes discovered on a different one.
        """
        try:
            parsed = urlsplit(target_url(domain))
        except ValueError:
            return ""
        try:
            port = parsed.port
        except ValueError:
            return ""
        if not parsed.hostname or port is None:
            return ""
        return f"{parsed.scheme}://{parsed.netloc}"

    def _known_urls(self, session_id: str, domain: str, authority: str = "") -> List[str]:
        """Discovered endpoint URLs on this domain, for tools that aim at them.

        Filtered to the seed's own host. linkfinder and js_routes extract full
        URLs out of JavaScript bundles, including third-party ones, and a
        scanner handed those would send traffic outside the target's scope.

        ``authority`` narrows the result to one ``scheme://host:port``. The
        trigger leaves it empty when it enumerates the authorities worth
        scanning (every port on the host must be visible, or a service on 3000
        is never found), but each scan pass sets it: a pass keyed on :3000 must
        not receive routes discovered on :3001, and a pass whose seed is a dead
        default port must not drag a live non-default port into its timeout.
        """
        seed_host = (host_from_domain(target_url(domain)) or "").lower()
        out: List[str] = []
        for ep in self.results.get(session_id, ToolResults()).endpoints:
            url = (ep.url or "").split("#", 1)[0]
            if not url.lower().startswith(("http://", "https://")):
                continue
            if seed_host and (host_from_domain(url) or "").lower() != seed_host:
                continue
            if authority and _authority_of(url) != authority:
                continue
            out.append(url)
        return out

    async def _evaluate_conditional_triggers(self, session_id: str, investigation_id: str, domain: str, completed_tool, queued_keys: set, running_tasks: list):
        session = self.sessions[session_id]
        results = self.results.get(session_id, ToolResults())
        remote = not self._is_local_target(domain)
        # The ROE gate keys off this, not off `remote`: a remote host the
        # program explicitly opted into (allow_aggressive=True) scans identical
        # to a local one, and a local one is never gated.
        aggressive_ok = self._aggressive_allowed(session_id, domain)

        async def launch_tool(tool, domain, extra_urls=None):
            tool_key = f"{tool.name}:{domain}"
            selected = self._session_tools.get(session_id)
            if selected is not None and tool.name not in selected:
                session.tool_statuses[tool_key] = ToolStatus.SKIPPED
                return False
            run_kwargs = (
                {"extra_urls_override": extra_urls} if extra_urls is not None else {}
            )
            identities = self._identities_for_session(session_id)
            legacy = self._auth.get(session_id)
            legacy_auth = legacy.dict() if hasattr(legacy, "dict") else legacy

            async def _run_one(auth=None, identity_label=None):
                return await self._run_tool(session_id, investigation_id, domain, tool,
                                            auth=auth, identity_label=identity_label, **run_kwargs)

            try:
                ok = await _run_one(auth=None, identity_label=None)
                # For auth-capable tools, also run per identity so login-gated
                # surfaces are discovered and attributed.
                if self._tool_supports_auth(tool):
                    for ident in identities:
                        ok = await _run_one(auth=ident.model_dump(), identity_label=ident.label) or ok
                elif not identities and legacy_auth and (legacy_auth.get('cookies') or legacy_auth.get('headers')):
                    # Legacy single-auth behavior for auth-capable-like custom tools.
                    ok = await _run_one(auth=legacy_auth, identity_label='default') or ok
                if ok:
                    await self._evaluate_conditional_triggers(session_id, investigation_id, domain, tool, queued_keys, running_tasks)
                return ok
            except Exception as e:
                print(f"Task {tool_key} failed: {redact_text(e)}")
                return False

        # 1. WordPress detection (Trigger WPScan)
        wordpress_detected = False
        for endpoint in results.endpoints:
            url_lower = endpoint.url.lower()
            if "wp-content" in url_lower or "wp-includes" in url_lower or "wp-json" in url_lower:
                wordpress_detected = True
                break
        if wordpress_detected and aggressive_ok:
            wpscan_key = f"wpscan:{domain}"
            if wpscan_key not in queued_keys:
                queued_keys.add(wpscan_key)
                session.tool_statuses[wpscan_key] = ToolStatus.WAITING
                session.logs.append(f"[{datetime.utcnow().strftime('%H:%M:%S')}] WordPress detected on {domain}. Scheduling WPScan.")
                task_launch = asyncio.create_task(launch_tool(self.wpscan, domain))
                running_tasks.append(task_launch)

        # 2. JavaScript found (Trigger LinkFinder and SecretFinder)
        js_detected = False
        for endpoint in results.endpoints:
            # The path decides, not the whole URL. A bundle served as
            # "/main.js?v=2" does not end in ".js", and real ones are
            # versioned -- so a suffix test silently skipped the exact files
            # worth reading while still passing a test that used a bare path.
            if _is_javascript_bundle(endpoint.url):
                js_detected = True
                break
        if js_detected:
            # js_routes reads the bundle the target already serves. LinkFinder
            # and SecretFinder read secrets and links; js_routes reads the route
            # table, which is the one thing that shows up in a single-page app
            # and nowhere else. Without it an SPA recon finds its own shell and
            # static assets and never its API.
            #
            # LinkFinder/SecretFinder with `-e` follow every script a page
            # references, including third-party CDNs. They are therefore held
            # behind the host's aggressive opt-in; js_routes does its own
            # same-origin check and stays available to passive runs.
            js_tools = ([self.linkfinder, self.secretfinder, self.js_routes]
                        if aggressive_ok else [self.js_routes])
            for tool in js_tools:
                tool_key = f"{tool.name}:{domain}"
                if tool_key not in queued_keys:
                    queued_keys.add(tool_key)
                    session.tool_statuses[tool_key] = ToolStatus.WAITING
                    session.logs.append(f"[{datetime.utcnow().strftime('%H:%M:%S')}] JavaScript file(s) detected. Scheduling {tool.name}.")
                    task_launch = asyncio.create_task(launch_tool(tool, domain))
                    running_tasks.append(task_launch)

        # 3. API endpoints found (Trigger Kiterunner)
        api_detected = False
        for endpoint in results.endpoints:
            url_lower = endpoint.url.lower()
            if "/api" in url_lower or "/v1" in url_lower or "/v2" in url_lower or "swagger" in url_lower:
                api_detected = True
                break
        if api_detected and aggressive_ok:
            kiterunner_key = f"kiterunner:{domain}"
            if kiterunner_key not in queued_keys:
                queued_keys.add(kiterunner_key)
                session.tool_statuses[kiterunner_key] = ToolStatus.WAITING
                session.logs.append(f"[{datetime.utcnow().strftime('%H:%M:%S')}] API endpoint(s) detected. Scheduling Kiterunner.")
                task_launch = asyncio.create_task(launch_tool(self.kiterunner, domain))
                running_tasks.append(task_launch)

        # 4. Host discovery (Trigger dnsx)
        if completed_tool.name == "subfinder" and results.hosts:
            dnsx_key = f"dnsx:{domain}"
            if dnsx_key not in queued_keys:
                queued_keys.add(dnsx_key)
                session.tool_statuses[dnsx_key] = ToolStatus.WAITING
                session.logs.append(f"[{datetime.utcnow().strftime('%H:%M:%S')}] Hosts discovered. Scheduling dnsx resolution.")
                task_launch = asyncio.create_task(launch_tool(self.dnsx, domain))
                running_tasks.append(task_launch)

        # 5. Discovered open ports (Trigger Nmap, tlsx and port-scoped HTTpx)
        if completed_tool.name == "naabu" and results.ports and aggressive_ok:
            # Trigger Nmap
            nmap_key = f"nmap:{domain}"
            if nmap_key not in queued_keys:
                queued_keys.add(nmap_key)
                session.tool_statuses[nmap_key] = ToolStatus.WAITING
                session.logs.append(f"[{datetime.utcnow().strftime('%H:%M:%S')}] Open ports discovered. Scheduling Nmap scan.")
                task_launch = asyncio.create_task(launch_tool(self.nmap, domain))
                running_tasks.append(task_launch)

            # Trigger HTTpx against the ports naabu actually found.
            #
            # httpx ran concurrently with naabu, on the bare host, so it probed
            # port 80/443 and nothing else. A service on 3000 (or 8000, or 9200)
            # was invisible to it, and because httpx exits 0 when it reaches
            # nothing the run was logged as "completed successfully" with zero
            # endpoints -- so every downstream trigger that keys off httpx
            # (katana, ffuf, linkfinder, kiterunner) never fired either. The
            # whole HTTP half of recon was silently blind to non-default ports.
            #
            # The port list is naabu's, so this cannot widen the scan beyond
            # what the port scan already touched; it only re-aims the probe.
            #
            # One batched pass over all of them, not one container per port: a
            # host with eight open ports used to start eight containers, each
            # paying image startup, broker round-trips and a semaphore slot for
            # a single probe. httpx takes a comma-joined -u list, so one run
            # probes every port for one startup cost.
            http_ports = sorted({
                p.number for p in results.ports
                if p.state == "open" and p.protocol == "tcp"
            })
            port_urls = [target_url(f"{domain}:{p}") for p in http_ports]
            if port_urls:
                port_batch_key = f"httpx:{domain}:ports"
                if port_batch_key not in queued_keys:
                    queued_keys.add(port_batch_key)
                    # httpx:{domain} is also the base bare-host probe's status;
                    # a pass that is already running must not be demoted to
                    # WAITING by this one being queued behind it.
                    if session.tool_statuses.get(f"httpx:{domain}") not in (
                        ToolStatus.RUNNING, ToolStatus.RETRYING
                    ):
                        session.tool_statuses[f"httpx:{domain}"] = ToolStatus.WAITING
                    session.logs.append(
                        f"[{datetime.utcnow().strftime('%H:%M:%S')}] "
                        f"Open port(s) {', '.join(str(p) for p in http_ports)} on "
                        f"{domain}. Scheduling one httpx pass over "
                        f"{len(port_urls)} port URL(s)."
                    )
                    task_launch = asyncio.create_task(
                        launch_tool(self.httpx_probe, domain, extra_urls=port_urls)
                    )
                    running_tasks.append(task_launch)

            # Trigger tlsx on TLS ports
            has_tls_ports = any(p.number in [443, 8443] or p.protocol == "https" for p in results.ports)
            if has_tls_ports:
                tlsx_key = f"tlsx:{domain}"
                if tlsx_key not in queued_keys:
                    queued_keys.add(tlsx_key)
                    session.tool_statuses[tlsx_key] = ToolStatus.WAITING
                    session.logs.append(f"[{datetime.utcnow().strftime('%H:%M:%S')}] TLS ports discovered. Scheduling tlsx.")
                    task_launch = asyncio.create_task(launch_tool(self.tlsx, domain))
                    running_tasks.append(task_launch)

        # 7. HTTP surface confirmed (Trigger nuclei vulnerability templates).
        #
        # Gated on aggressive allowance, not on the passive/aggressive sets: a
        # template run sends crafted payloads, which is exactly the traffic a
        # program's rules of engagement govern. Without this, the Juice Shop E2E
        # produced four header-level findings on an application with confirmed
        # SQLi, because the only vulnerability scanner in the pipeline was
        # reachable only through grant-gated MCP tools the agent could not use
        # here.
        if aggressive_ok:
            # Scope nuclei at the authorities httpx/katana actually confirmed, not
            # at the bare domain. Recon normalizes a target to `host`, so a
            # service on 3000 (or 8080, or 9200) is invisible to a scan aimed at
            # port 80 -- which is where the Juice Shop SQLi lives, on 3000.
            #
            # The URL set is `_known_urls`, which is filtered to the seed's own
            # host -- never the session-wide endpoint list. On a real site the
            # crawlers scrape genuinely third-party URLs (SSO, CDNs, analytics,
            # OAuth providers), and handing those to a template scanner is active
            # traffic to a host no ROE rule covers. The Juice Shop E2E never hit
            # this because every endpoint stays on the local box; the flipkart
            # E2E scheduled `nuclei:https://login.microsoftonline.com:443`
            # against a page that only linked there.
            #
            # Static assets are not a scan surface. A bundle is not an API route,
            # and handing nuclei the crawl root and every .js file as a scan
            # target spends its budget re-fetching files that were just read.
            known = self._known_urls(session_id, domain)
            known_scan = sorted({
                u.split("#", 1)[0] for u in known
                if not _is_javascript_bundle(u) and not _is_static_asset(u)
            })
            vuln_targets = sorted({_authority_of(u) for u in known_scan} - {""})
            # Scan routes, not just the authority. nuclei is handed the discovered
            # endpoints as targets, and that list is the whole point: an injection
            # behind a query string on a route nothing links to
            # (/rest/products/search?q=) is never requested by a scan aimed at the
            # homepage alone.
            #
            # Which is why the route count is part of the key. This block first runs
            # when httpx confirms the service, and at that point recon holds the
            # root URL and nothing else -- katana and js_routes have not reported
            # yet, so the parameterised routes that make this worth running do not
            # exist. Keying on the authority alone marked it done for the whole
            # session, and the Juice Shop E2E scanned one URL and reported a clean
            # run against an application with confirmed SQLi. Keying on the route
            # count lets each later tool that widens the surface schedule a pass.
            scan_routes = {
                target: sorted({
                    u for u in known_scan
                    if _authority_of(u) == target
                })
                for target in vuln_targets
            }
            for target in vuln_targets:
                for tool in [self.nuclei]:
                    route_count = len(scan_routes.get(target) or [])
                    # queued_keys keeps the route count in the key: it is what
                    # lets each later widening of the surface schedule its own
                    # pass (test: an unchanged surface is not scanned again,
                    # a widened one is).
                    tool_key = f"{tool.name}:{target}:{route_count}"
                    if tool_key in queued_keys:
                        continue
                    queued_keys.add(tool_key)

                    # The status table is keyed WITHOUT the route count.
                    # _run_tool_body writes f"{tool.name}:{domain}", so a
                    # suffixed entry here was a ghost: never updated again,
                    # left WAITING, swept to SKIPPED at session end, and
                    # counted in the progress denominator for the whole run --
                    # so progress crawled and the session log claimed scans
                    # that were never scheduled.
                    status_key = f"{tool.name}:{target}"
                    pending_key = f"{session_id}:{tool.name}:{target}"

                    # Coalesce: if a pass for this target has been scheduled
                    # but has not started yet, fold these routes into it rather
                    # than stacking another one behind the per-target lock.
                    # Its route set is computed when it acquires the lock, so
                    # it scans everything known by then -- never fewer routes.
                    if pending_key in self._pending_passes:
                        continue
                    self._pending_passes.add(pending_key)

                    # Do not demote a pass that is already running (or waiting
                    # to retry) back to WAITING just because a reschedule was
                    # queued behind it.
                    if session.tool_statuses.get(status_key) not in (
                        ToolStatus.RUNNING, ToolStatus.RETRYING
                    ):
                        session.tool_statuses[status_key] = ToolStatus.WAITING
                    session.logs.append(
                        f"[{datetime.utcnow().strftime('%H:%M:%S')}] "
                        f"HTTP surface confirmed on {target}. Scheduling {tool.name} "
                        f"over {route_count} route(s) "
                        f"({'local target' if not remote else 'remote target (ROE allow_aggressive)'})."
                    )
                    task_launch = asyncio.create_task(launch_tool(tool, target))
                    running_tasks.append(task_launch)
  
        # 6. Active HTTP web service found (Trigger GitTools, ffuf, TruffleHog)
        if completed_tool.name in ["httpx", "katana"] and results.endpoints:
            triggered_tools = [self.trufflehog, self.gittools, self.ffuf]
            for tool in triggered_tools:
                # ffuf (content enumeration) and gittools are active/brute-force
                # checks; never run them against real-world targets unless a
                # program has explicitly opted that host in.
                if not aggressive_ok and tool.name in self.AGGRESSIVE_TOOLS:
                    continue
                tool_key = f"{tool.name}:{domain}"
                if tool_key not in queued_keys:
                    queued_keys.add(tool_key)
                    session.tool_statuses[tool_key] = ToolStatus.WAITING
                    session.logs.append(f"[{datetime.utcnow().strftime('%H:%M:%S')}] Active web endpoints found. Scheduling {tool.name}.")
                    task_launch = asyncio.create_task(launch_tool(tool, domain))
                    running_tasks.append(task_launch)

    def _identities_for_session(self, session_id: str) -> List[ReconIdentity]:
        return list(self._identities.get(session_id) or [])

    def _tool_supports_auth(self, tool) -> bool:
        # gau/waybackurls are passive archive sources; no auth. Others that accept
        # auth arg in get_command/run: katana, httpx_probe, ffuf, nuclei.
        return tool.name in {"katana", "httpx", "ffuf", "nuclei"}

    async def _run_tool(self, session_id: str, investigation_id: str, domain: str, tool,
                        extra_urls_override=None, auth: Optional[dict] = None, identity_label: Optional[str] = None):
        run_key = f"{session_id}:{domain}:{identity_label or 'unauth'}"
        if getattr(tool, "serialize_per_target", False):
            # A scanner that fans out across every discovered URL is safe once and
            # unsafe when several passes overlap. The conditional trigger schedules
            # a fresh pass every time the route set widens, so katana, js_routes,
            # ffuf and linkfinder can each start one while the previous scan is
            # still running: six concurrent nuclei processes against one local
            # container took Juice Shop from 220MiB to its 6GiB limit, and once the
            # target stopped answering every scan in flight reported "0 findings" --
            # a scanner that cannot reach its target reports a clean bill of health.
            #
            # Key the lock on the host, not the domain string: `juice_shop` (base
            # dispatch) and `http://juice_shop:3000` (triggered, port-scoped) are the
            # same box and the same scan surface, and separately-locked runs would
            # overlap against the very container whose memory we are protecting.
            lock_key = f"{session_id}:{(host_from_domain(domain) or domain).lower()}"
            lock = self._target_locks.setdefault(lock_key, asyncio.Lock())
            async with lock:
                success, results = await self._run_tool_body(
                    session_id, investigation_id, domain, tool, run_key,
                    extra_urls_override=extra_urls_override, auth=auth, identity_label=identity_label)
        else:
            success, results = await self._run_tool_body(
                session_id, investigation_id, domain, tool, run_key,
                extra_urls_override=extra_urls_override, auth=auth, identity_label=identity_label)

        # The graph push happens here, not in the body: the merge into the
        # session's results has to stay inside the semaphore and the per-target
        # lock (the next pass computes its route set from that merge), but tens
        # of thousands of Cypher round-trips do not need to hold either while
        # they run. A failed push is noted, not fatal -- the session still holds
        # the results, and a graph outage must not turn a completed scan into a
        # failed one.
        if results is not None:
            await self._push_to_graph_safe(session_id, investigation_id, results)
        return success

    def _planned_targets(self, tool, session_id: str, domain: str, identity_label: Optional[str] = None):
        """The URLs an incremental pass should still cover, or None if it does not dedupe.

        Returns only what has not been scanned yet this session, so a rescheduler
        hands the scanner exactly the routes that widened the surface instead of
        re-running the whole template set over every URL seen so far.
        """
        if not getattr(tool, "dedupe_scanned_urls", False) or not hasattr(tool, "_targets"):
            return None
        extra = (
            self._known_urls(session_id, domain, self._explicit_authority(domain))
            if getattr(tool, "accepts_extra_urls", False) else None
        )
        key = f"{session_id}:{domain}:{identity_label or 'unauth'}"
        already = self._scanned_urls.get(key, set())
        return [u for u in tool._targets(domain, extra) if u not in already]

    def _merge_results(self, session_id: str, results: ToolResults):
        """Fold a tool's results into the session's, deduplicated.

        Repeated passes over a widening surface re-see what earlier passes
        already reported (the seed URL, the first crawl's routes), and the
        session's lists are what become the final counts, the graph push and
        every downstream trigger's input -- so duplicates would inflate all
        three. Keyed the way a re-see happens: a host by value, a port by
        where it listens, an endpoint by what answered at it.
        """
        acc = self.results.setdefault(session_id, ToolResults())

        seen_hosts = {h.value for h in acc.hosts}
        for host in results.hosts:
            if host.value not in seen_hosts:
                seen_hosts.add(host.value)
                acc.hosts.append(host)

        seen_ports = {(p.host, p.number, p.protocol) for p in acc.ports}
        for port in results.ports:
            key = (port.host, port.number, port.protocol)
            if key not in seen_ports:
                seen_ports.add(key)
                acc.ports.append(port)

        seen_endpoints = {
            (e.host, e.url, e.method): e for e in acc.endpoints
        }
        for endpoint in results.endpoints:
            key = (endpoint.host, endpoint.url, endpoint.method)
            existing = seen_endpoints.get(key)
            if existing is None:
                seen_endpoints[key] = endpoint
                acc.endpoints.append(endpoint)
                continue
            seen_params = {
                (p.name, p.location) for p in existing.parameters
            }
            for parameter in endpoint.parameters:
                param_key = (parameter.name, parameter.location)
                if param_key in seen_params:
                    continue
                seen_params.add(param_key)
                existing.parameters.append(parameter)

        # A widening pass re-matches the same template at the same URL, so key
        # on the pair that identifies the issue rather than the whole object.
        seen_findings = {(f.url, f.template_id) for f in acc.findings}
        for finding in results.findings:
            key = (finding.url, finding.template_id)
            if key not in seen_findings:
                seen_findings.add(key)
                acc.findings.append(finding)

    async def _run_tool_body(self, session_id: str, investigation_id: str, domain: str, tool,
                             run_key: str, extra_urls_override=None, auth: Optional[dict] = None, identity_label: Optional[str] = None):
        """Run one pass of ``tool``. Returns ``(success, results)``.

        ``results`` is what the caller should push to the graph (None when
        there is nothing to push); the merge into the session's own results
        happens here, inside the semaphore and the per-target lock, so the
        next pass's route set is complete before it computes it.
        """
        session = self.sessions[session_id]
        tool_key = f"{tool.name}:{domain}"
        label = identity_label

        # This pass has started, so the trigger may schedule a catch-up behind
        # it: from here on the pass itself (its RUNNING status) is what gates
        # rescheduling, not the queued marker.
        self._pending_passes.discard(f"{session_id}:{tool.name}:{domain}")

        planned = self._planned_targets(tool, session_id, domain, label)

        # Same session, same target, nothing new to look at: the earlier run(s)
        # already covered every URL this one would scan. Re-running it burns the
        # tool's whole budget to rediscover a result we have. COMPLETED, not
        # SKIPPED, because the work it was scheduled for was done -- the log says
        # so, so "scanned and clean" stays distinguishable from "never ran".
        if planned is not None and not planned:
            timestamp = datetime.utcnow().strftime("%H:%M:%S")
            session.logs.append(
                f"[{timestamp}] {tool.name} on {domain}: no new targets since the "
                f"earlier pass this session; nothing to scan."
            )
            session.tool_statuses[tool_key] = ToolStatus.COMPLETED
            return True, None
        extra_urls = planned if planned is not None else None

        async with self.semaphore:
            session.current_tool = tool.name
            # Retry budget follows the tool's own wall clock. A tool that gets
            # 600s or more has already spent a quarter of an hour on one
            # attempt; a third attempt of a budget that large is a session
            # killer, not resilience. Short-running probes keep the third.
            budget = getattr(tool, "timeout", None) or settings.TOOL_TIMEOUT
            max_attempts = 2 if budget >= 600 else 3
            success = False
            final_results = None

            for attempt in range(1, max_attempts + 1):
                timestamp = datetime.utcnow().strftime("%H:%M:%S")
                who = f" identity={label}" if label else ""
                if attempt == 1:
                    session.tool_statuses[tool_key] = ToolStatus.RUNNING
                    session.logs.append(f"[{timestamp}] Starting {tool.name} on {domain}{who} (Attempt {attempt}/{max_attempts})")
                else:
                    session.tool_statuses[tool_key] = ToolStatus.RETRYING
                    session.logs.append(f"[{timestamp}] Retrying {tool.name} on {domain}{who} (Attempt {attempt}/{max_attempts})")

                try:
                    # Hand the tool the endpoints discovered so far on this
                    # domain, so a scanner can aim at real routes instead of
                    # only at the seed URL. Only tools declaring
                    # accepts_extra_urls get them; everything else is called
                    # exactly as before, so no other tool's command changes.
                    # A deduplicated tool gets only the URLs it has not seen
                    # yet, so a rescan after the surface widened costs a scan of
                    # the new routes, not a replay of the whole template set.
                    if extra_urls_override is not None:
                        # A batch re-aim (httpx at the discovered ports): the
                        # extra list is the whole point of this run, so it is
                        # forced through even for a tool that does not
                        # ordinarily consume extra URLs.
                        results = await tool.run(
                            domain, extra_urls=extra_urls_override, force_extra=True, auth=auth)
                    elif getattr(tool, "accepts_extra_urls", False):
                        results = await tool.run(
                            domain,
                            extra_urls=(self._known_urls(
                                            session_id, domain,
                                            self._explicit_authority(domain))
                                        if extra_urls is None else extra_urls),
                            auth=auth)
                    else:
                        results = await tool.run(domain, auth=auth)
                    # Stamp discovered endpoints with the identity that produced them.
                    if label:
                        for ep in results.endpoints:
                            if not ep.identity_label:
                                ep.identity_label = label

                    # How the container exited decides what this attempt means.
                    # A deadline stop kept the partial output and will hit the
                    # same budget again on any retry, so the attempt is final:
                    # TIMED_OUT, with the evidence it produced. An OOM kill is
                    # final too -- the same command against the same limit dies
                    # the same way -- but there is no partial success to report
                    # downstream, so it is a failure. Neither is retried.
                    timed_out = bool(getattr(results, "timed_out", False))
                    oom_killed = bool(getattr(results, "oom_killed", False))

                    timestamp_done = datetime.utcnow().strftime("%H:%M:%S")
                    if timed_out:
                        session.logs.append(
                            f"[{timestamp_done}] {tool.name} stopped at its budget on "
                            f"{domain}; keeping partial output (Attempt {attempt}/{max_attempts})"
                        )
                    elif oom_killed:
                        session.logs.append(
                            f"[{timestamp_done}] {tool.name} was OOM-killed on {domain} "
                            f"(Attempt {attempt}/{max_attempts})"
                        )
                    else:
                        session.logs.append(f"[{timestamp_done}] {tool.name} completed successfully on {domain}")

                    self._merge_results(session_id, results)
                    for note in getattr(results, "notes", []) or []:
                        # A parser that drops results has to say so, or
                        # "fuzzed and found nothing" is indistinguishable from
                        # "never ran".
                        session.logs.append(
                            f"[{datetime.utcnow().strftime('%H:%M:%S')}] "
                            f"{tool.name} on {domain}: {note}"
                        )

                    if planned:
                        key = f"{session_id}:{domain}:{label or 'unauth'}"
                        self._scanned_urls.setdefault(key, set()).update(planned)

                    final_results = results
                    if oom_killed:
                        session.tool_statuses[tool_key] = ToolStatus.FAILED
                        break  # success stays False; no retry of a dying limit
                    if timed_out:
                        session.tool_statuses[tool_key] = ToolStatus.TIMED_OUT
                        success = True
                        break
                    session.tool_statuses[tool_key] = ToolStatus.COMPLETED
                    success = True
                    break
                except asyncio.TimeoutError:
                    timestamp_err = datetime.utcnow().strftime("%H:%M:%S")
                    session.logs.append(f"[{timestamp_err}] {tool.name} timed out on {domain} (Attempt {attempt}/{max_attempts})")
                    if attempt < max_attempts:
                        await asyncio.sleep(1) # wait 1s before retry
                except Exception as e:
                    timestamp_err = datetime.utcnow().strftime("%H:%M:%S")
                    session.logs.append(f"[{timestamp_err}] {tool.name} failed on {domain}: {e} (Attempt {attempt}/{max_attempts})")
                    if attempt < max_attempts:
                        await asyncio.sleep(1) # wait 1s before retry

            if not success and final_results is None:
                timestamp_failed = datetime.utcnow().strftime("%H:%M:%S")
                session.logs.append(f"[{timestamp_failed}] {tool.name} failed on {domain} after {max_attempts} attempts.")
                session.tool_statuses[tool_key] = ToolStatus.FAILED

            # Reset current tool if this was the last running one
            if session.current_tool == tool.name:
                other_running = [k.split(":")[0] for k, v in session.tool_statuses.items() if v in [ToolStatus.RUNNING, ToolStatus.RETRYING] and k != tool_key]
                session.current_tool = other_running[0] if other_running else None

            # Update overall progress
            completed = sum(1 for s in session.tool_statuses.values()
                           if s in [ToolStatus.COMPLETED, ToolStatus.SKIPPED, ToolStatus.TIMED_OUT, ToolStatus.FAILED])
            session.progress = (completed / len(session.tool_statuses)) * 100.0
            await self._persist_session_snapshot(session_id)

            return success, final_results

    async def _push_to_graph_safe(self, session_id: str, investigation_id: str, results: ToolResults):
        """Push a pass's results with retries; never raises.

        The session already holds the results either way, so an unreachable
        graph costs persistence, not evidence -- which is why an ultimate
        failure is a session log line rather than a failed tool run.
        """
        delay = 2.0
        for attempt in range(1, 4):
            try:
                await self._push_to_graph(investigation_id, results)
                return
            except Exception as e:
                if attempt == 3:
                    self.sessions[session_id].logs.append(
                        f"[{datetime.utcnow().strftime('%H:%M:%S')}] graph push failed "
                        f"after {attempt} attempts; results are kept in the session but "
                        f"were not persisted to the graph: {type(e).__name__}: {redact_text(str(e))}"
                    )
                    print(f"Failed to push results for session {session_id} to graph after {attempt} attempts: {type(e).__name__}: {redact_text(e)}")
                else:
                    print(f"Failed to push results for session {session_id} to graph on attempt {attempt}/3: {type(e).__name__}: {redact_text(e)}. Retrying in {delay}s...")
                    await asyncio.sleep(delay)
                    delay *= 2

    async def _push_to_graph(self, investigation_id: str, results: ToolResults):
        # A single recon run yields tens of thousands of endpoints spread over a
        # few hundred distinct hosts. Upserting the host inside the per-endpoint
        # loop cost one Cypher round-trip per endpoint -- ~46k redundant calls on
        # the toom.de run, which dominated wall-clock at roughly 50 minutes.
        # upsert_host is idempotent on host value (it posts only {"value": ...}),
        # so resolving each distinct host once and reusing its node id is exactly
        # equivalent, just without the repeat traffic.
        #
        # The distinct set is built synchronously, in first-seen order (hosts,
        # then port hosts, then endpoint hosts, each keeping the source_tool of
        # its first appearance -- the same attribution the sequential loop gave
        # the first upsert of a value), then resolved concurrently behind a
        # small local gate so a thousand-host batch does not open a thousand
        # parallel queries against Neo4j.
        sources: Dict[str, str] = {}

        def claim(value: str, source_tool: str):
            if value not in sources:
                sources[value] = source_tool

        for host in results.hosts:
            claim(host.value, host.source_tool)
        for port in results.ports:
            claim(port.host, port.source_tool)
        for endpoint in results.endpoints:
            claim(endpoint.host, endpoint.source_tool)

        host_ids: Dict[str, str] = {}
        gate = asyncio.Semaphore(20)

        async def resolve_host(value: str):
            async with gate:
                host_obj = await graph_client.upsert_host(
                    investigation_id, HostResult(value=value, source_tool=sources[value]))
                host_ids[value] = host_obj["id"]

        if sources:
            await asyncio.gather(*(resolve_host(v) for v in sources))

        # Ports and endpoints are written after every host id exists, in
        # parallel, deduplicated within the batch: a widened-surface pass
        # re-reports routes earlier passes already wrote, and upserting them
        # again is the same round-trip cost as the first time for no change.
        # The write jobs are kept as data and turned into coroutines chunk by
        # chunk, so a 50k-endpoint batch does not allocate 50k coroutine frames
        # or queue 50k tasks at once -- only a bounded window is ever in flight.
        def unique(items, key_of):
            seen = set()
            out = []
            for item in items:
                key = key_of(item)
                if key not in seen:
                    seen.add(key)
                    out.append(item)
            return out

        port_jobs = [
            (host_ids[port.host], port)
            for port in unique(results.ports, lambda p: (p.host, p.number, p.protocol))
        ]
        endpoint_jobs = [
            (host_ids[endpoint.host], endpoint)
            for endpoint in unique(results.endpoints,
                                   lambda e: (e.host, e.url, e.method))
        ]

        async def write_all(jobs, upsert):
            outcomes = []
            for i in range(0, len(jobs), 200):
                chunk = [upsert(*job) for job in jobs[i:i + 200]]
                outcomes.extend(await asyncio.gather(*chunk, return_exceptions=True))
            return outcomes

        # Endpoint ids are needed to attach findings, so this variant keeps the
        # (job, outcome) pairing that write_all discards. gather preserves the
        # order of its awaitables, so zipping each chunk back is exact.
        endpoint_ids: Dict[tuple, str] = {}

        async def write_endpoints(jobs):
            outcomes = []
            for i in range(0, len(jobs), 200):
                chunk = jobs[i:i + 200]
                chunk_outcomes = await asyncio.gather(
                    *(graph_client.upsert_endpoint(*job) for job in chunk),
                    return_exceptions=True)
                for (_, endpoint), outcome in zip(chunk, chunk_outcomes):
                    if isinstance(outcome, dict) and outcome.get("id"):
                        endpoint_ids[(endpoint.host, endpoint.url, endpoint.method)] = outcome["id"]
                outcomes.extend(chunk_outcomes)
            return outcomes

        port_outcomes, endpoint_outcomes = await asyncio.gather(
            write_all(port_jobs, graph_client.upsert_port),
            write_endpoints(endpoint_jobs))
        for outcome in port_outcomes + endpoint_outcomes:
            if isinstance(outcome, BaseException):
                raise outcome

        parameter_jobs = []
        seen_parameter_jobs = set()
        for endpoint in unique(results.endpoints,
                               lambda e: (e.host, e.url, e.method)):
            endpoint_id = endpoint_ids.get((endpoint.host, endpoint.url, endpoint.method))
            if not endpoint_id:
                continue
            for parameter in endpoint.parameters:
                key = (endpoint_id, parameter.name, parameter.location)
                if key in seen_parameter_jobs:
                    continue
                seen_parameter_jobs.add(key)
                parameter_jobs.append((endpoint_id, parameter))

        if parameter_jobs:
            parameter_outcomes = await write_all(parameter_jobs, graph_client.upsert_parameter)
            for outcome in parameter_outcomes:
                if isinstance(outcome, BaseException):
                    raise outcome

        # Findings last: each is attached to the endpoint it was matched at, so
        # that endpoint must already exist. A match whose URL is not in this
        # batch's endpoint set (the endpoint upsert failed, or the finding came
        # from a tool that reports findings without endpoints) is skipped
        # rather than invented as a free-floating node.
        finding_jobs = []
        for finding in unique(results.findings,
                              lambda f: (f.url, f.template_id)):
            endpoint_id = endpoint_ids.get((finding.host, finding.url, finding.method))
            if endpoint_id:
                finding_jobs.append((endpoint_id, finding))

        if finding_jobs:
            async def write_finding(endpoint_id, finding):
                return await graph_client.create_finding(endpoint_id, "endpoint", {
                    "title": finding.title or finding.template_id,
                    "vuln_type": finding.vuln_type,
                    "severity": finding.severity,
                    "confidence": "MEDIUM",
                    "status": "UNCONFIRMED",
                    "description": finding.description or finding.title or finding.template_id,
                    "evidence": finding.evidence,
                    "evidence_sources": ["mcp_tool_result"],
                })

            for i in range(0, len(finding_jobs), 200):
                chunk = finding_jobs[i:i + 200]
                outcomes = await asyncio.gather(
                    *(write_finding(endpoint_id, finding) for endpoint_id, finding in chunk),
                    return_exceptions=True)
                for outcome in outcomes:
                    if isinstance(outcome, BaseException):
                        raise outcome

    async def cancel_session(self, session_id: str):
        self._stop_heartbeat(session_id)
        for task in list(self.running_tasks.get(session_id, [])):
            task.cancel()
        self.running_tasks.pop(session_id, None)

        root_task = self._session_tasks.get(session_id)
        if root_task is not None:
            root_task.cancel()

        if session_id in self.sessions and session_id not in self._finalized_sessions:
            await self._finalize_abnormal_session(session_id, "cancelled")

    def normalize_domain(self, domain: str) -> str:
        """Strip scheme and trailing slashes from domain."""
        d = domain.lower().strip()
        if "://" in d:
            d = d.split("://")[1]
        return d.split("/")[0]

    # Multi-part public suffixes (registrable domain = last two labels without
    # these). Keep the common ones so apex-vs-subdomain scope matching is safe.
    MULTI_PART_SUFFIXES = {        "co.uk", "org.uk", "ac.uk", "gov.uk", "net.uk", "me.uk", "ltd.uk", "plc.uk",
        "com.au", "net.au", "org.au", "edu.au", "gov.au", "co.nz", "co.jp",
        "co.in", "net.in", "org.in", "com.br", "co.za", "com.cn", "com.hk",
        "com.tr", "com.my", "com.sg", "com.ph", "co.kr", "com.tw", "com.eg",
        "com.sa", "com.pk", "com.ng", "com.gh", "co.ke", "com.ar", "com.co",
    }

    def registrable_domain(self, domain: str) -> str:
        """Return the registrable (apex) domain, e.g. a.b.example.com -> example.com,
        and www.example.co.uk -> example.co.uk."""
        labels = self.normalize_domain(domain).split(".")
        if len(labels) <= 2:
            return ".".join(labels)
        tail2 = ".".join(labels[-2:])
        tail3 = ".".join(labels[-3:])
        if tail2 in self.MULTI_PART_SUFFIXES:
            return tail3
        return tail2

    def _scope_matches_any(self, norm_domain: str, normalized_scope: List[str]) -> bool:
        """Determine whether a requested domain is within an allowed scope.

        The runner is the enforcement point, so this must answer the same
        question it does (``_match`` in app/roe/scope_check.py): an exact host
        rule covers only that host, and a rule containing a wildcard uses
        fnmatch semantics. It deliberately does not treat an apex as covering
        its subdomains or every sibling on the registrable domain -- programs
        commonly list individual hosts and exclude others on the same apex
        (``vendors.example.com`` without ``buy.example.com``), and widening the
        matcher here made recon accept a host the runner would refuse.
        """
        for allowed in normalized_scope:
            if not allowed:
                continue
            # A CIDR is a range of hosts, and the runner enforces it that way
            # (_match in app/roe/scope_check.py). Comparing it as a string refuses
            # a scope the runner will honor, and it is this method that recon's own
            # reconciliation gate runs with, so the divergence is not hypothetical.
            if "/" in allowed and "://" not in allowed:
                try:
                    if ipaddress.ip_address(norm_domain) in ipaddress.ip_network(allowed):
                        return True
                except ValueError:
                    continue
                continue
            # Keep the literal host for exact rules; wildcard rules use the
            # same fnmatch call as the runner, so `*.example.com` does not
            # match `example.com` in either copy.
            if "*" in allowed or "?" in allowed or "[" in allowed:
                if fnmatch.fnmatch(norm_domain, allowed):
                    return True
                continue
            if norm_domain == allowed:
                return True
        return False

    async def _investigation_aggressive(self, investigation_id: str) -> bool:
        """The investigation's explicit active-traffic authorization.

        The graph record is the source of truth; the ROE rule copies it. If the
        record cannot be read we default to the model default (True), which is
        what graph_db would have returned for a record that predates the field.
        """
        try:
            investigation = await graph_client.get_investigation(investigation_id)
            if isinstance(investigation, dict):
                return bool(investigation.get("aggressive", True))
        except Exception as e:
            print(f"Could not read aggressive flag for {investigation_id}: {redact_text(e)}")
        return True

    async def _auto_validate_local(self, session_id: str, session, investigation_id: str, domains: List[str]):
        """Ask the runner to drain deterministic candidates for a local target.

        Never raises: recon already succeeded, and a validation pass that could
        not start is a missing second stage, not a failed scan. Its outcome is
        recorded in the session log so "no findings" is distinguishable from
        "validation never ran".
        """
        import httpx
        url = f"{settings.RUNNER_URL.rstrip('/')}/investigations/{investigation_id}/auto-validate"
        headers = {"Authorization": f"Bearer {settings.RUNNER_ADMIN_TOKEN}",
                   "Content-Type": "application/json"}
        payload = {"max_candidates": 25}
        auth_obj = self._auth.get(session_id)
        recon_auth = auth_obj.dict() if hasattr(auth_obj, "dict") else auth_obj
        if recon_auth and (recon_auth.get("cookies") or recon_auth.get("headers")):
            payload["auth"] = {"headers": recon_auth.get("headers") or {}, "cookies": recon_auth.get("cookies") or {}}
        stamp = datetime.utcnow().strftime('%H:%M:%S')

        # Recon is the hardest load the target sees, and a container that was
        # healthy when httpx probed it may be restarting by the time validation
        # runs. Starting the campaign into a restart is worse than waiting: the
        # first probes come back "connect_error", which is a true observation
        # about nothing and lands as UNCONFIRMED findings. Give the target one
        # minute to answer a single GET before spending a candidate budget on it.
        ready = await self._wait_for_target(domains, timeout=60)
        if not ready:
            session.logs.append(
                f"[{stamp}] Deterministic validation skipped: "
                f"{', '.join(domains)} did not answer a readiness probe after 60s"
            )
            return

        try:
            async with httpx.AsyncClient(timeout=600) as client:
                resp = await client.post(url, headers=headers, json=payload)
            if resp.status_code != 200:
                session.logs.append(
                    f"[{stamp}] Deterministic validation did not start: runner "
                    f"returned {resp.status_code}: {resp.text[:200]}"
                )
                return
            data = resp.json()
        except Exception as e:
            session.logs.append(
                f"[{stamp}] Deterministic validation did not start: "
                f"{type(e).__name__}: {redact_text(str(e))}"
            )
            return

        if data.get("aborted_unreachable"):
            session.logs.append(
                f"[{stamp}] Deterministic validation aborted: the target stopped "
                f"answering after {data.get('executed', 0)} candidate(s); the "
                f"remaining {data.get('considered', 0)} were left unrun rather "
                f"than recorded as evidence"
            )
        by_verdict = data.get("by_result") or data.get("by_outcome") or {}
        session.logs.append(
            f"[{stamp}] Deterministic validation drained {data.get('executed', 0)} "
            f"candidate(s) from {data.get('generated', 0)} generated "
            f"({', '.join(domains)}); verdicts: "
            f"{', '.join(f'{k}={v}' for k, v in by_verdict.items()) or 'none'}"
            + (f"; {len(data['dropped_undecidable'])} candidate(s) dropped as "
               f"undecidable" if data.get("dropped_undecidable") else "")
        )

    async def _seed_authenticated_dvwa(self, session_id: str, investigation_id: str,
                                       domain: str, auth: Optional[dict]) -> None:
        stamp = datetime.utcnow().strftime('%H:%M:%S')
        host = (host_from_domain(domain) or domain).lower()
        if "dvwa" not in host:
            return
        if not auth or not (auth.get("cookies") or auth.get("headers")):
            self.sessions[session_id].logs.append(f"[{stamp}] DVWA auth seed: skipped (no auth).")
            return
        self.sessions[session_id].logs.append(f"[{stamp}] DVWA auth seed: starting for {domain}.")
        base = target_url(domain).rstrip("/")
        seeds = [f"{base}/index.php", f"{base}/setup.php", f"{base}/security.php"]
        headers = dict((auth.get("headers") or {}))
        cookies = auth.get("cookies") or {}
        if cookies:
            cookie_val = "; ".join(f"{k}={v}" for k, v in cookies.items() if k and v is not None)
            if cookie_val:
                headers["Cookie"] = cookie_val
        found: List[str] = []
        stamp = datetime.utcnow().strftime('%H:%M:%S')
        try:
            import httpx
            from .tools.base import absolute_url
            async with httpx.AsyncClient(timeout=15, follow_redirects=True, verify=False) as client:
                for seed in seeds:
                    body = ""
                    ok = False
                    last_status = None
                    last_url = ""
                    for host_hdr in [None, "localhost", "127.0.0.1"]:
                        req_headers = dict(headers)
                        if host_hdr:
                            req_headers["Host"] = host_hdr
                        try:
                            r = await client.get(seed, headers=req_headers)
                        except Exception as e:
                            last_status = f"err:{type(e).__name__}"
                            continue
                        last_status = r.status_code
                        last_url = str(r.url)
                        if r.status_code >= 400:
                            continue
                        body = r.text or ""
                        if "login.php" in str(r.url) and "logout" not in body.lower():
                            continue
                        ok = True
                        break
                    if not ok:
                        self.sessions[session_id].logs.append(
                            f"[{stamp}] DVWA auth seed: {seed} not usable status={last_status} url={last_url[:120]}"
                        )
                        continue
                    hrefs = re.findall(r'''(?:href|action)=["']([^"'#>]+)''', body, re.I)
                    vuln_hrefs = [h for h in hrefs if "vulnerabilities" in h.lower()]
                    self.sessions[session_id].logs.append(
                        f"[{stamp}] DVWA auth seed: {seed} ok hrefs={len(hrefs)} vuln_hrefs={len(vuln_hrefs)}"
                    )
                    for href in hrefs:
                        if href.startswith(("http://", "https://", "//")):
                            abs_url = absolute_url(href, seed)
                        else:
                            from urllib.parse import urljoin
                            abs_url = urljoin(seed, href)
                        if not abs_url:
                            continue
                        if (host_from_domain(abs_url) or "").lower() != host:
                            continue
                        if "/vulnerabilities/" in abs_url or abs_url.rstrip("/").endswith("/index.php"):
                            found.append(abs_url.split("#", 1)[0])
        except Exception as e:
            self.sessions[session_id].logs.append(
                f"[{stamp}] DVWA auth seed failed: {type(e).__name__}: {redact_text(str(e))}"
            )
            return
        uniq = []
        seen = set()
        for u in found:
            if u not in seen:
                seen.add(u)
                uniq.append(u)
        if not uniq:
            self.sessions[session_id].logs.append(
                f"[{stamp}] DVWA auth seed: no authenticated vulnerability links discovered."
            )
            return
        results = ToolResults()
        for u in uniq[:80]:
            results.endpoints.append(EndpointResult(
                host=host_from_domain(u) or host,
                url=u,
                method="GET",
                source_tool="auth_seed",
            ))
        form_count = 0
        try:
            import httpx
            async with httpx.AsyncClient(timeout=15, follow_redirects=True, verify=False) as client:
                for u in [u for u in uniq[:80] if "/vulnerabilities/" in u]:
                    body = ""
                    for host_hdr in [None, "localhost", "127.0.0.1"]:
                        req_headers = dict(headers)
                        if host_hdr:
                            req_headers["Host"] = host_hdr
                        try:
                            r = await client.get(u, headers=req_headers)
                        except Exception:
                            continue
                        if r.status_code >= 400:
                            continue
                        candidate_body = r.text or ""
                        if "login.php" in str(r.url) and "logout" not in candidate_body.lower():
                            continue
                        body = candidate_body
                        break
                    if not body:
                        continue
                    for form in extract_forms(body, u):
                        form_host = (host_from_domain(form.url) or "").lower()
                        if form_host and form_host != host:
                            continue
                        results.endpoints.append(EndpointResult(
                            host=form_host or host,
                            url=form.url,
                            method=form.method,
                            source_tool="form_seed",
                            parameters=[
                                ParameterResult(
                                    name=p.name,
                                    location=p.location,
                                    param_type=p.param_type,
                                    example_value=p.example_value,
                                )
                                for p in form.parameters
                            ],
                        ))
                        form_count += 1
        except Exception as e:
            self.sessions[session_id].logs.append(
                f"[{stamp}] DVWA form seed failed: {type(e).__name__}: {redact_text(str(e))}"
            )
        if form_count:
            self.sessions[session_id].logs.append(
                f"[{stamp}] DVWA form seed: added parameter metadata from {form_count} form(s)."
            )
        self._merge_results(session_id, results)
        await self._push_to_graph_safe(session_id, investigation_id, results)
        self.sessions[session_id].logs.append(
            f"[{stamp}] DVWA auth seed: added {len(results.endpoints)} authenticated endpoint(s)."
        )

    @staticmethod
    async def _wait_for_target(domains: List[str], timeout: float = 60.0) -> bool:
        """Wait until at least one domain answers a plain GET.

        Readiness is deliberately shallow: any HTTP status proves the server is
        listening and routing, which is all the campaign needs. A redirect or a
        401 is just as good as a 200 here -- the question is whether a restart
        is in progress, not whether a route is public.
        """
        import httpx
        hosts = []
        for domain in domains:
            host = domain if "://" in domain else f"http://{domain}"
            hosts.append(host)
        deadline = asyncio.get_event_loop().time() + timeout
        while True:
            for host in hosts:
                try:
                    async with httpx.AsyncClient(timeout=5, verify=False) as client:
                        await client.get(host, follow_redirects=False)
                        return True
                except Exception:
                    continue
            if asyncio.get_event_loop().time() >= deadline:
                return False
            await asyncio.sleep(3)

    async def _ensure_roe_rules(self, investigation_id: str, scope_domains: list):
        try:
            aggressive = await self._investigation_aggressive(investigation_id)
            roe_rules = await fetch_roe_rules(
                settings.RUNNER_URL,
                investigation_id,
                token=settings.RUNNER_ADMIN_TOKEN,
            )
            existing = {
                r.get("pattern"): bool(r.get("allow_aggressive"))
                for r in roe_rules
                if r.get("pattern")
            }
            for d in scope_domains:
                if not d:
                    continue
                # Upsert: also (re)post when the rule exists but its aggressive
                # flag disagrees, so toggling the investigation propagates.
                if d in existing and existing[d] == aggressive:
                    continue
                try:
                    await self._create_roe_rule(investigation_id, d, "allow", aggressive)
                except Exception as e:
                    print(f"Failed to create ROE rule for {d}: {redact_text(e)}")
        except Exception as e:
            print(f"Failed to ensure ROE rules: {redact_text(e)}")

    async def _create_roe_rule(self, investigation_id: str, pattern: str, rule_type: str, allow_aggressive: bool):
        import httpx
        url = f"{settings.RUNNER_URL.rstrip('/')}/roe/scope"
        headers = {"Authorization": f"Bearer {settings.RUNNER_ADMIN_TOKEN}", "Content-Type": "application/json"}
        async with httpx.AsyncClient(timeout=10) as client:
            await client.post(url, headers=headers, json={
                "investigation_id": investigation_id,
                "pattern": pattern,
                "rule_type": rule_type,
                "allow_aggressive": allow_aggressive
            })

    async def reconcile_stale_sessions(self):
        try:
            investigations = await graph_client.list_investigations()
        except Exception as e:
            print(f"Failed to list investigations for stale-session reconciliation: {type(e).__name__}: {redact_text(e)}")
            return
        for investigation in investigations:
            investigation_id = investigation.get("id")
            if not investigation_id:
                continue
            try:
                sessions = await graph_client.list_recon_sessions(investigation_id)
            except Exception as e:
                print(
                    f"Failed to list recon sessions for investigation {investigation_id}: "
                    f"{type(e).__name__}: {redact_text(e)}"
                )
                continue
            for session in sessions:
                if session.get("status") not in ("running", "accepted"):
                    continue
                task = self._session_tasks.get(session.get("id"))
                live = (
                    session.get("id") in self.sessions
                    and task is not None
                    and not task.done()
                    and self.sessions[session.get("id")].status in ("accepted", "running")
                )
                if not live:
                    await self._mark_stale_graph_session(session)

    async def _mark_stale_graph_session(self, session: dict):
        session_id = session.get("id")
        if not session_id:
            return
        tool_results = dict(session.get("tool_results") or {})
        statuses = dict(tool_results.get("tool_statuses") or {})
        for key, value in list(statuses.items()):
            if value in ("waiting", "pending", "running", "retrying"):
                statuses[key] = "failed"
        tool_results["tool_statuses"] = statuses
        tool_results["current_tool"] = None
        logs = list(tool_results.get("logs") or [])
        logs.append(
            f"[{datetime.utcnow().strftime('%H:%M:%S')}] Session marked interrupted: "
            "no active in-process worker was found."
        )
        tool_results["logs"] = logs
        try:
            await graph_client.update_recon_session(session_id, "interrupted", tool_results)
        except Exception as e:
            print(f"Failed to mark stale recon session {session_id}: {type(e).__name__}: {redact_text(e)}")

    async def start_session(self, request: ReconRequest) -> dict:
        # Validate scope before accepting
        try:
            scope_domains = await graph_client.get_program_scope(request.investigation_id)
            normalized_scope = [self.normalize_domain(d) for d in scope_domains]
        except Exception as e:
            raise HTTPException(status_code=400, detail=f"Could not fetch program scope: {redact_detail(e)}")

        # Ensure ROE rules exist for scope domains (auto-sync)
        try:
            await self._ensure_roe_rules(request.investigation_id, scope_domains)
        except Exception:
            pass

        # Reconcile the selection record (graph scope_domains) against the
        # enforcement record (the runner's ROE rules) before anything is
        # selected. Without this the two copies drift: recon picks hosts the
        # runner will refuse, and the failure surfaces as a rejected session
        # rather than as the scope bug it actually is.
        try:
            roe_rules = await fetch_roe_rules(
                settings.RUNNER_URL,
                request.investigation_id,
                token=settings.RUNNER_ADMIN_TOKEN,
            )
        except Exception as e:
            raise HTTPException(
                status_code=400,
                detail=(
                    f"Could not fetch enforced scope from the active runner for "
                    f"{request.investigation_id}: {e}. Recon will not start a scan "
                    f"whose scope it cannot verify."
                ),
            )
        roe_scope = [r.get("pattern") for r in roe_rules if r.get("pattern")]
        # Store full allow rules so aggressive gating can apply most-specific precedence.
        aggressive_patterns = [
            r for r in roe_rules
            if r.get("rule_type") == "allow" and r.get("pattern")
        ]

        reconciliation = reconcile(
            normalized_scope,
            roe_scope,
            matcher=self._scope_matches_any,
        )
        if not reconciliation.agreed:
            raise HTTPException(
                status_code=400,
                detail=ScopeReconciliationError(
                    reconciliation.unauthorized,
                    normalized_scope,
                    roe_scope,
                ).args[0],
                headers=out_of_scope_headers(reconciliation.unauthorized),
            )

        out_of_scope = []
        normalized_requested = []
        seen = set()
        for domain in request.domains:
            norm_domain = self.normalize_domain(domain)
            if norm_domain in seen:
                continue
            seen.add(norm_domain)
            normalized_requested.append(norm_domain)

            # The runner decides scope on the destination host, so a bare
            # `juice_shop` rule authorizes `juice_shop:3000`. Ask the matcher the
            # same question the reconciler and the runner ask -- with ports
            # reduced -- or a legitimately in-scope service on a non-default
            # port is rejected at the door. The session still keeps the port in
            # `normalized_requested`, because that is which service to scan.
            is_in_scope = self._scope_matches_any(
                _scope_host(norm_domain),
                [_scope_host(s) for s in normalized_scope],
            )
            if not is_in_scope:
                out_of_scope.append(domain)

        known_tools = {tool.name for tool in self.tools} | {self.js_routes.name}
        requested_tools = set(request.tools or [])
        unknown_tools = sorted(requested_tools - known_tools)
        if unknown_tools:
            raise HTTPException(
                status_code=400,
                detail=f"Unknown recon tool(s): {', '.join(unknown_tools)}",
            )
        if requested_tools:
            selected_tools = frozenset(requested_tools)
        else:
            selected_tools = frozenset(known_tools)

        if out_of_scope:
            session_id = str(uuid.uuid4())
            self.sessions[session_id] = ReconSessionStatus(
                session_id=session_id,
                investigation_id=request.investigation_id,
                status="rejected",
                tool_statuses={},
                progress=0.0,
                current_tool=None,
                logs=[]
            )
            raise HTTPException(
                status_code=400,
                detail=f"Requested domains out of scope for program {request.investigation_id}: {', '.join(out_of_scope)}",
                headers=out_of_scope_headers(out_of_scope),
            )

        try:
            has_auth = bool(request.identities) or bool(request.auth and (request.auth.cookies or request.auth.headers))
            existing_sessions = await graph_client.list_recon_sessions(request.investigation_id)
            for s in existing_sessions:
                if s["status"] not in ("running", "accepted") or set(s["domains"]) != set(normalized_requested):
                    continue
                sid = s["id"]
                task = self._session_tasks.get(sid)
                live_session = (
                    sid in self.sessions
                    and task is not None
                    and not task.done()
                    and self.sessions[sid].status in ("accepted", "running")
                )
                if not live_session:
                    await self._mark_stale_graph_session(s)
                    continue
                if has_auth:
                    continue
                print(f"Deduplicating recon session for investigation {request.investigation_id}")
                return {"session_id": sid, "duplicate_of": sid}
        except Exception as e:
            print(f"Failed to check for existing sessions: {redact_text(e)}")

        session_id = str(uuid.uuid4())
        tool_statuses = {}
        for domain in normalized_requested:
            for tool in self.tools:
                tool_statuses[f"{tool.name}:{domain}"] = ToolStatus.WAITING

        self.sessions[session_id] = ReconSessionStatus(
            session_id=session_id,
            investigation_id=request.investigation_id,
            status="accepted",
            tool_statuses=tool_statuses,
            progress=0.0,
            current_tool=None,
            logs=[f"[{datetime.utcnow().strftime('%H:%M:%S')}] Recon session accepted."]
        )

        try:
            await graph_client.create_recon_session(session_id, request.investigation_id, normalized_requested, "accepted")
        except Exception as e:
            print(f"Warning: Failed to persist recon session {session_id} to graph_db: {type(e).__name__}: {redact_text(e)}")

        # Make the ROE aggressive allowance (if any) visible to run_session and
        # the conditional triggers, which key off _aggressive_allowed.
        self._aggressive_rules[session_id] = aggressive_patterns
        self._session_tools[session_id] = selected_tools

        identities: List[ReconIdentity] = list(request.identities or [])
        if not identities and request.auth and (request.auth.cookies or request.auth.headers):
            identities = [ReconIdentity(label="default", **request.auth.model_dump())]
        # Backward compat: keep single auth field as primary default identity.
        if identities:
            self._auth[session_id] = identities[0]
        else:
            self._auth[session_id] = request.auth
        self._identities[session_id] = identities

        has_auth = bool(identities)
        labels = [i.label for i in identities]
        self.sessions[session_id].logs.append(
            f"[{datetime.utcnow().strftime('%H:%M:%S')}] Auth identities received: {len(identities)} ({', '.join(labels) if labels else 'none'})."
        )

        # Start background task with normalized domains
        task = asyncio.create_task(self.run_session(session_id, request.investigation_id, normalized_requested))
        self._session_tasks[session_id] = task
        task.add_done_callback(lambda _: self._session_tasks.pop(session_id, None))

        return {"session_id": session_id}

orchestrator = ReconOrchestrator()


# The scope rejection's `detail` is a human sentence (it names the program id),
# which is too coarse for the panel to display safely. This header carries the
# rejected domains on their own so the UI can name them without re-parsing
# prose, while `detail` stays byte-identical for logs and existing consumers.
OUT_OF_SCOPE_HEADER = "X-Wraith-Out-Of-Scope"
_SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9._-]{1,253}$")
_MAX_OUT_OF_SCOPE_HEADER_HOSTS = 10


def out_of_scope_headers(domains: List[str]) -> Dict[str, str]:
    """Build the machine-readable rejection header.

    `domains` is raw client input, so only entries that are already bare
    hostnames are forwarded; anything else (CRLF, spaces, ports, markup) is
    dropped rather than escaped, since a partial list is still useful and an
    injected header never is.
    """
    safe = [d.strip() for d in domains if _SAFE_HOST_RE.match(d.strip())]
    if not safe:
        return {}
    return {OUT_OF_SCOPE_HEADER: ",".join(safe[:_MAX_OUT_OF_SCOPE_HEADER_HOSTS])}
