from app.redaction import redact_text
try:
    from app.redaction import redact_detail
except Exception:
    from app.redaction import redact_text as redact_detail
from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from typing import List, Optional
from ..auth import require_admin_token
from ..schemas import ReconRequest, ReconSessionStatus, ReconSessionResults
from ..orchestrator import orchestrator

router = APIRouter()

# /start spawns tool containers on the host Docker socket and /cancel tears them
# down. Both are mutating, so both require the admin token. The read routes stay
# open because the frontend reads session status to render progress.
@router.post("/start", dependencies=[Depends(require_admin_token)])
async def start_recon(request: ReconRequest, response: Response):
    res = await orchestrator.start_session(request)
    if res.get("duplicate_of"):
        response.status_code = status.HTTP_200_OK
    else:
        response.status_code = status.HTTP_202_ACCEPTED
    return res

@router.get("/{session_id}/status", response_model=ReconSessionStatus)
async def get_status(session_id: str):
    if session_id in orchestrator.sessions:
        return orchestrator.sessions[session_id]

    # Fallback to graph_db
    try:
        from ..graph_client import graph_client
        session = await graph_client.get_recon_session(session_id)
    except HTTPException:
        raise
    except Exception as e:
        # Distinguish missing session from graph backend outage.
        status_code = getattr(getattr(e, "response", None), "status_code", None)
        if status_code == 404:
            raise HTTPException(status_code=404, detail="Session not found")
        print(f"Fallback to graph_db failed for session {session_id}: {redact_text(e)}")
        raise HTTPException(status_code=503, detail="Session state unavailable")

    tool_results = session.get("tool_results", {}) or {}
    tool_statuses_raw = tool_results.get("tool_statuses", {}) or {}
    logs = tool_results.get("logs", [])

    from ..schemas import ToolStatus
    tool_statuses = {k: ToolStatus(v) for k, v in tool_statuses_raw.items()}

    return ReconSessionStatus(
        session_id=session["id"],
        investigation_id=session.get("investigation_id") or session.get("program_id", ""),
        status=session["status"],
        tool_statuses=tool_statuses,
        progress=float(tool_results.get(
            "progress",
            100.0 if session["status"] not in ("running", "accepted") else 0.0,
        )),
        current_tool=tool_results.get("current_tool"),
        logs=logs
    )

@router.get("/sessions", response_model=List[dict])
async def list_sessions(investigation_id: Optional[str] = None, program_id: Optional[str] = None):
    inv_id = investigation_id or program_id
    if not inv_id:
        raise HTTPException(status_code=400, detail="investigation_id or program_id query parameter is required")

    from ..graph_client import graph_client
    try:
        return await graph_client.list_recon_sessions(inv_id)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to fetch sessions: {redact_detail(e)}")

@router.get("/{session_id}/results", response_model=ReconSessionResults)
async def get_results(session_id: str):
    if session_id not in orchestrator.sessions:
        raise HTTPException(status_code=404, detail="Session not found")

    results = orchestrator.results.get(session_id, None)
    if results is None:
        from ..schemas import ToolResults
        results = ToolResults()

    return ReconSessionResults(session_id=session_id, results=results)

@router.post("/{session_id}/cancel", dependencies=[Depends(require_admin_token)])
async def cancel_recon(session_id: str):
    if session_id in orchestrator.sessions:
        await orchestrator.cancel_session(session_id)
        return {"status": "cancelled"}

    # Graph-only/orphaned session: mark terminal so UI/ops can recover.
    try:
        from ..graph_client import graph_client
        session = await graph_client.get_recon_session(session_id)
    except Exception as e:
        status_code = getattr(getattr(e, "response", None), "status_code", None)
        if status_code == 404:
            raise HTTPException(status_code=404, detail="Session not found")
        raise HTTPException(status_code=503, detail="Session state unavailable")

    current = (session or {}).get("status")
    if current in ("completed", "failed", "partial", "interrupted", "cancelled"):
        return {"status": current}

    tool_results = (session or {}).get("tool_results", {}) or {}
    tool_results["current_tool"] = None
    statuses = tool_results.get("tool_statuses")
    if isinstance(statuses, dict):
        for k, v in list(statuses.items()):
            if v in ("waiting", "pending", "running", "retrying"):
                statuses[k] = "cancelled"
    logs = tool_results.get("logs")
    if not isinstance(logs, list):
        logs = []
        tool_results["logs"] = logs
    logs.append("Cancelled by operator (orphaned session; no in-memory worker).")
    try:
        from ..graph_client import graph_client
        await graph_client.update_recon_session(session_id, "cancelled", tool_results)
    except Exception:
        raise HTTPException(status_code=503, detail="Session state unavailable")
    return {"status": "cancelled"}
