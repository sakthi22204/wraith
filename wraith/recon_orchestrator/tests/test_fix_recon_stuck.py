import pytest
import asyncio
import logging
from unittest.mock import AsyncMock, patch, MagicMock
from app.orchestrator import ReconOrchestrator
from app.schemas import ReconSessionStatus, ToolStatus

@pytest.mark.asyncio
async def test_update_recon_session_retry_success():
    orchestrator = ReconOrchestrator()
    session_id = "test-session-123"

    # Setup state
    orchestrator.sessions[session_id] = ReconSessionStatus(
        session_id=session_id,
        program_id="p1",
        status="running",
        tool_statuses={},
        progress=0.0
    )

    # First call (at start with "running") succeeds.
    # Subsequent calls (at end with "completed") fails once, then succeeds.
    call_count = 0
    async def mock_update(sid, status, tool_results=None):
        nonlocal call_count
        if status == "running":
            return

        call_count += 1
        if call_count == 1:
            raise Exception("Transient network issue")
        return

    mock_graph = AsyncMock()
    mock_graph.update_recon_session.side_effect = mock_update
    mock_graph.create_scan_session.return_value = {"id": "legacy_scan_id"}

    with patch("app.orchestrator.graph_client", mock_graph), \
         patch("asyncio.sleep") as mock_sleep:

        # Mock run_session's tool spawning to immediately complete
        with patch.object(orchestrator, "_run_tool", return_value=True):
             await orchestrator.run_session(session_id, "p1", [])

        # Called once for "running" and twice for "completed"
        assert mock_graph.update_recon_session.call_count == 3
        assert mock_sleep.call_count == 1
        mock_sleep.assert_called_with(2.0)

@pytest.mark.asyncio
async def test_update_recon_session_retry_exhausted(caplog):
    orchestrator = ReconOrchestrator()
    session_id = "test-session-456"

    orchestrator.sessions[session_id] = ReconSessionStatus(
        session_id=session_id,
        program_id="p1",
        status="running",
        tool_statuses={},
        progress=0.0
    )

    async def mock_update(sid, status, tool_results=None):
        if status == "running":
            return
        # Always fail for the final status
        raise Exception("Persistent API Down")

    mock_graph = AsyncMock()
    mock_graph.update_recon_session.side_effect = mock_update
    mock_graph.create_scan_session.return_value = {"id": "legacy_scan_id"}

    with patch("app.orchestrator.graph_client", mock_graph), \
         patch("asyncio.sleep") as mock_sleep, \
         caplog.at_level(logging.ERROR, logger="recon_orchestrator"):

        with patch.object(orchestrator, "_run_tool", return_value=True):
             await orchestrator.run_session(session_id, "p1", [])

        assert mock_graph.update_recon_session.call_count == 5
        assert mock_sleep.call_count == 2

        error_logs = [record.message for record in caplog.records if record.levelno == logging.ERROR]
        assert len(error_logs) == 2
        assert all("CRITICAL ERROR" in message for message in error_logs)
        assert all(session_id in message for message in error_logs)


@pytest.mark.asyncio
async def test_cancelled_session_is_finalized():
    orchestrator = ReconOrchestrator()
    session_id = "test-session-cancel"
    session = ReconSessionStatus(
        session_id=session_id,
        program_id="p1",
        status="running",
        tool_statuses={
            "subfinder:example.com": ToolStatus.RUNNING,
            "nmap:example.com": ToolStatus.WAITING,
        },
        progress=25.0,
    )
    orchestrator.sessions[session_id] = session
    mock_graph = AsyncMock()
    mock_graph.update_recon_session.return_value = {}

    with patch("app.orchestrator.graph_client", mock_graph), \
         patch.object(orchestrator, "_run_session_body", AsyncMock(side_effect=asyncio.CancelledError)):
        with pytest.raises(asyncio.CancelledError):
            await orchestrator.run_session(session_id, "p1", ["example.com"])

    assert session.status == "cancelled"
    assert session.tool_statuses["subfinder:example.com"] == ToolStatus.CANCELLED
    assert session.tool_statuses["nmap:example.com"] == ToolStatus.CANCELLED
    assert session.current_tool is None
    assert mock_graph.update_recon_session.await_args.args[0] == session_id
    assert mock_graph.update_recon_session.await_args.args[1] == "cancelled"


@pytest.mark.asyncio
async def test_aborted_session_is_finalized():
    orchestrator = ReconOrchestrator()
    session_id = "test-session-abort"
    session = ReconSessionStatus(
        session_id=session_id,
        program_id="p1",
        status="running",
        tool_statuses={"subfinder:example.com": ToolStatus.RUNNING},
        progress=25.0,
    )
    orchestrator.sessions[session_id] = session
    mock_graph = AsyncMock()
    mock_graph.update_recon_session.return_value = {}

    with patch("app.orchestrator.graph_client", mock_graph), \
         patch.object(orchestrator, "_run_session_body", AsyncMock(side_effect=RuntimeError("boom"))):
        with pytest.raises(RuntimeError):
            await orchestrator.run_session(session_id, "p1", ["example.com"])

    assert session.status == "failed"
    assert session.tool_statuses["subfinder:example.com"] == ToolStatus.FAILED
    assert mock_graph.update_recon_session.await_args.args[0] == session_id
    assert mock_graph.update_recon_session.await_args.args[1] == "failed"


@pytest.mark.asyncio
async def test_cancel_session_cancels_root_and_tool_tasks():
    orchestrator = ReconOrchestrator()
    session_id = "test-session-task-cancel"
    orchestrator.sessions[session_id] = ReconSessionStatus(
        session_id=session_id,
        program_id="p1",
        status="running",
        tool_statuses={},
        progress=10.0,
    )
    root_task = asyncio.create_task(asyncio.Event().wait())
    tool_task = asyncio.create_task(asyncio.Event().wait())
    orchestrator._session_tasks[session_id] = root_task
    orchestrator.running_tasks[session_id] = [tool_task]
    mock_graph = AsyncMock()
    mock_graph.update_recon_session.return_value = {}

    with patch("app.orchestrator.graph_client", mock_graph):
        await orchestrator.cancel_session(session_id)
        await asyncio.gather(root_task, tool_task, return_exceptions=True)

    assert root_task.cancelled()
    assert tool_task.cancelled()
    assert orchestrator.sessions[session_id].status == "cancelled"
    assert session_id not in orchestrator._session_tasks
    assert session_id not in orchestrator.running_tasks
    assert mock_graph.update_recon_session.await_count >= 1


@pytest.mark.asyncio
async def test_startup_reconciliation_marks_only_stale_sessions():
    orchestrator = ReconOrchestrator()
    stale_id = "stale-session"
    live_id = "live-session"
    orchestrator.sessions[live_id] = ReconSessionStatus(
        session_id=live_id,
        program_id="p1",
        status="running",
        tool_statuses={},
        progress=10.0,
    )
    live_task = asyncio.create_task(asyncio.Event().wait())
    orchestrator._session_tasks[live_id] = live_task
    mock_graph = AsyncMock()
    mock_graph.list_investigations.return_value = [{"id": "p1"}]
    mock_graph.list_recon_sessions.return_value = [
        {"id": stale_id, "status": "running", "domains": ["example.com"]},
        {"id": live_id, "status": "running", "domains": ["example.com"]},
    ]
    mock_graph.update_recon_session.return_value = {}

    with patch("app.orchestrator.graph_client", mock_graph):
        await orchestrator.reconcile_stale_sessions()

    assert mock_graph.update_recon_session.await_count == 1
    assert mock_graph.update_recon_session.await_args.args[0] == stale_id
    assert mock_graph.update_recon_session.await_args.args[1] == "interrupted"

    live_task.cancel()
    await asyncio.gather(live_task, return_exceptions=True)
