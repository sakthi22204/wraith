import pytest
import asyncio
from unittest.mock import AsyncMock, patch
from app.orchestrator import ReconOrchestrator
from app.schemas import ReconRequest, ReconSessionStatus, ToolStatus

@pytest.mark.asyncio
async def test_start_recon_marks_stale_graph_session_and_starts_new_one():
    orchestrator = ReconOrchestrator()

    mock_graph = AsyncMock()
    mock_graph.list_recon_sessions.return_value = [
        {"id": "existing_id", "status": "running", "domains": ["example.com"]}
    ]
    mock_graph.get_program_scope.return_value = ["example.com"]
    mock_graph.create_recon_session.return_value = {"id": "new_id"}
    mock_graph.update_recon_session.return_value = {}

    with patch("app.orchestrator.graph_client", mock_graph), \
         patch.object(orchestrator, "run_session", AsyncMock()):
        request = ReconRequest(program_id="p1", domains=["example.com"])
        res = await orchestrator.start_session(request)

        assert res["session_id"] != "existing_id"
        assert "duplicate_of" not in res
        assert mock_graph.update_recon_session.await_args.args[0] == "existing_id"
        assert mock_graph.update_recon_session.await_args.args[1] == "interrupted"


@pytest.mark.asyncio
async def test_start_recon_deduplicates_only_a_live_in_process_session():
    orchestrator = ReconOrchestrator()
    live_task = asyncio.create_task(asyncio.Event().wait())
    orchestrator.sessions["existing_id"] = ReconSessionStatus(
        session_id="existing_id",
        investigation_id="p1",
        status="running",
        tool_statuses={"subfinder:example.com": ToolStatus.RUNNING},
        progress=0.0,
    )
    orchestrator._session_tasks["existing_id"] = live_task

    mock_graph = AsyncMock()
    mock_graph.list_recon_sessions.return_value = [
        {"id": "existing_id", "status": "running", "domains": ["example.com"]}
    ]
    mock_graph.get_program_scope.return_value = ["example.com"]

    with patch("app.orchestrator.graph_client", mock_graph):
        request = ReconRequest(program_id="p1", domains=["example.com"])
        res = await orchestrator.start_session(request)

    assert res["session_id"] == "existing_id"
    assert res["duplicate_of"] == "existing_id"
    assert mock_graph.update_recon_session.await_count == 0

    live_task.cancel()
    await asyncio.gather(live_task, return_exceptions=True)

@pytest.mark.asyncio
async def test_start_recon_new_session_after_completion():
    orchestrator = ReconOrchestrator()

    mock_graph = AsyncMock()
    mock_graph.list_recon_sessions.return_value = [
        {"id": "old_id", "status": "completed", "domains": ["example.com"]}
    ]
    mock_graph.get_program_scope.return_value = ["example.com"]
    mock_graph.create_recon_session.return_value = {"id": "new_id"}

    with patch("app.orchestrator.graph_client", mock_graph):
        request = ReconRequest(program_id="p1", domains=["example.com"])
        res = await orchestrator.start_session(request)

        assert res["session_id"] != "old_id"
        assert "duplicate_of" not in res
