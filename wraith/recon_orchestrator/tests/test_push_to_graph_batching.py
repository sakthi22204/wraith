"""Regression: _push_to_graph must resolve each distinct host exactly once.

A toom.de recon produced 53,922 endpoints across ~942 hosts. The previous
implementation called upsert_host once per endpoint, so ~53k of those calls
were redundant Cypher round-trips that dominated the run's wall-clock.
"""
import pytest

from app import orchestrator as orch
from app.schemas import ToolResults, HostResult, EndpointResult, ParameterResult


class _FakeGraph:
    def __init__(self):
        self.host_calls = []
        self.endpoint_calls = []
        self.port_calls = []
        self.parameter_calls = []
        self._next = 0

    async def upsert_host(self, investigation_id, host: HostResult):
        self.host_calls.append(host.value)
        self._next += 1
        return {"id": f"host-{self._next}"}

    async def upsert_endpoint(self, host_id, endpoint):
        self.endpoint_calls.append((host_id, endpoint.url))
        return {"id": f"ep-{endpoint.url}"}

    async def upsert_parameter(self, endpoint_id, parameter):
        self.parameter_calls.append((endpoint_id, parameter.name, parameter.location))
        return {"id": f"p-{endpoint_id}-{parameter.name}"}

    async def upsert_port(self, host_id, port):
        self.port_calls.append((host_id, port))


@pytest.fixture
def fake_graph(monkeypatch):
    g = _FakeGraph()
    monkeypatch.setattr(orch, "graph_client", g)
    return g


def _endpoint(host, url):
    return EndpointResult(host=host, url=url, method="GET", source_tool="gau")


@pytest.mark.asyncio
async def test_host_upserted_once_per_distinct_host(fake_graph):
    endpoints = []
    for i in range(500):
        # 5 distinct hosts, 500 endpoints -> 5 upserts, not 500.
        endpoints.append(_endpoint(f"h{i % 5}.example", f"https://h{i % 5}.example/{i}"))

    results = ToolResults(
        hosts=[HostResult(value=f"h{i}.example", source_tool="subfinder") for i in range(5)],
        endpoints=endpoints,
    )

    await orch.ReconOrchestrator.__new__(orch.ReconOrchestrator)._push_to_graph(
        "inv-1", results)

    assert len(fake_graph.host_calls) == 5, (
        f"expected 5 host upserts for 5 distinct hosts, got "
        f"{len(fake_graph.host_calls)}")
    assert len(set(fake_graph.host_calls)) == 5
    assert len(fake_graph.endpoint_calls) == 500


@pytest.mark.asyncio
async def test_host_not_prelisted_still_upserted_once(fake_graph):
    # Hosts seen only via endpoints (absent from results.hosts) must still be
    # created, and exactly once each.
    endpoints = [_endpoint("only.example", f"https://only.example/{i}") for i in range(50)]
    results = ToolResults(hosts=[], endpoints=endpoints)

    await orch.ReconOrchestrator.__new__(orch.ReconOrchestrator)._push_to_graph(
        "inv-2", results)

    assert fake_graph.host_calls == ["only.example"]
    assert len(fake_graph.endpoint_calls) == 50


@pytest.mark.asyncio
async def test_endpoint_ids_point_at_correct_host(fake_graph):
    endpoints = [
        _endpoint("a.example", "https://a.example/1"),
        _endpoint("b.example", "https://b.example/2"),
        _endpoint("a.example", "https://a.example/3"),
    ]
    results = ToolResults(
        hosts=[HostResult(value="a.example", source_tool="subfinder"),
               HostResult(value="b.example", source_tool="subfinder")],
        endpoints=endpoints,
    )

    await orch.ReconOrchestrator.__new__(orch.ReconOrchestrator)._push_to_graph(
        "inv-3", results)

    # endpoint_calls stores (host_id, url); we want url -> host_id.
    mapping = {url: host_id for host_id, url in fake_graph.endpoint_calls}
    # a.example was upserted first (host-1), b.example second (host-2).
    assert mapping["https://a.example/1"] == mapping["https://a.example/3"]
    assert mapping["https://b.example/2"] != mapping["https://a.example/1"]
    assert len(fake_graph.host_calls) == 2

class _FindingGraph(_FakeGraph):
    def __init__(self):
        super().__init__()
        self.finding_calls = []

    async def upsert_endpoint(self, host_id, endpoint):
        self.endpoint_calls.append((host_id, endpoint.url))
        # Mirror graph_api: an upsert returns the endpoint, including its id.
        return {"id": f"ep-{endpoint.url}"}

    async def create_finding(self, target_id, target_type, finding_data):
        self.finding_calls.append((target_id, target_type, finding_data))
        return {"id": "f-1"}


@pytest.mark.asyncio
async def test_nuclei_findings_are_attached_to_their_endpoint(monkeypatch):
    from app.schemas import FindingResult

    g = _FindingGraph()
    monkeypatch.setattr(orch, "graph_client", g)

    url = "http://juice_shop:3000/rest/products/search?q=1"
    results = ToolResults(
        endpoints=[_endpoint("juice_shop", url)],
        findings=[FindingResult(
            host="juice_shop", url=url, method="GET", source_tool="nuclei",
            vuln_type="sqli", severity="high", title="SQL Injection",
            description="Boolean-based blind", template_id="sqli",
            evidence="nuclei template 'sqli' matched at " + url,
        )],
    )

    await orch.ReconOrchestrator.__new__(orch.ReconOrchestrator)._push_to_graph(
        "inv-f", results)

    assert len(g.finding_calls) == 1
    target_id, target_type, data = g.finding_calls[0]
    assert target_id == f"ep-{url}"
    assert target_type == "endpoint"
    assert data["vuln_type"] == "sqli"
    assert data["status"] == "UNCONFIRMED"
    assert data["severity"] == "high"
    assert data["evidence_sources"] == ["mcp_tool_result"]


@pytest.mark.asyncio
async def test_endpoint_parameters_are_pushed_to_the_graph(fake_graph):
    url = "http://dvwa.local/vulnerabilities/sqli/"
    endpoint = _endpoint("dvwa.local", url)
    endpoint.parameters.append(ParameterResult(
        name="id", location="query", param_type="text", example_value="1"))
    results = ToolResults(endpoints=[endpoint])

    await orch.ReconOrchestrator.__new__(orch.ReconOrchestrator)._push_to_graph(
        "inv-param", results)

    assert fake_graph.parameter_calls == [(f"ep-{url}", "id", "query")]


def test_merge_results_union_parameters_for_the_same_endpoint():
    orchestrator = orch.ReconOrchestrator.__new__(orch.ReconOrchestrator)
    orchestrator.results = {}
    url = "http://dvwa.local/vulnerabilities/sqli/"
    first = _endpoint("dvwa.local", url)
    second = _endpoint("dvwa.local", url)
    second.parameters.append(ParameterResult(name="id", location="query", example_value="1"))

    orchestrator._merge_results("s1", ToolResults(endpoints=[first]))
    orchestrator._merge_results("s1", ToolResults(endpoints=[second]))

    assert len(orchestrator.results["s1"].endpoints) == 1
    assert [p.name for p in orchestrator.results["s1"].endpoints[0].parameters] == ["id"]


@pytest.mark.asyncio
async def test_a_finding_without_an_endpoint_is_not_invented(monkeypatch):
    """A Finding is attached to an Endpoint; creating one with no target would
    make a free-floating node the report cannot resolve."""
    from app.schemas import FindingResult

    g = _FindingGraph()
    monkeypatch.setattr(orch, "graph_client", g)

    results = ToolResults(
        endpoints=[_endpoint("juice_shop", "http://juice_shop:3000/api")],
        findings=[FindingResult(
            host="juice_shop", url="http://juice_shop:3000/other",
            method="GET", source_tool="nuclei", vuln_type="x",
            severity="info", title="X", template_id="x",
        )],
    )

    await orch.ReconOrchestrator.__new__(orch.ReconOrchestrator)._push_to_graph(
        "inv-g", results)

    assert g.finding_calls == []
