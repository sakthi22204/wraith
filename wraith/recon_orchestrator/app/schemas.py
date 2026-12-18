from pydantic import BaseModel, Field, AliasChoices, computed_field
from typing import List, Dict, Optional, Any
from enum import Enum

class ToolStatus(str, Enum):
    WAITING = "waiting"
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    SKIPPED = "skipped"
    TIMED_OUT = "timed_out"
    FAILED = "failed"
    RETRYING = "retrying"
    CANCELLED = "cancelled"

class AuthConfig(BaseModel):
    headers: Dict[str, str] = Field(default_factory=dict)
    cookies: Dict[str, str] = Field(default_factory=dict)
    csrf_token_url: Optional[str] = None
    csrf_token_field: Optional[str] = None
    csrf_header_name: Optional[str] = None


class ReconIdentity(AuthConfig):
    """One authenticated principal for recon. Label is persisted with endpoints."""
    label: str = "default"

    def redacted(self) -> "ReconIdentity":
        """Return a copy safe for logs/storage metadata (secrets removed, label kept)."""
        return ReconIdentity(
            label=self.label,
            headers={},
            cookies={},
            csrf_token_url=self.csrf_token_url,
            csrf_token_field=self.csrf_token_field,
            csrf_header_name=self.csrf_header_name,
        )

class ReconRequest(BaseModel):
    investigation_id: str = Field(..., validation_alias=AliasChoices("investigation_id", "program_id"))
    domains: List[str]
    tools: Optional[List[str]] = None
    # Backward-compatible single auth; treated as identity label "default".
    auth: Optional[AuthConfig] = None
    # Multi-identity recon (e.g. user_a, user_b, admin). Runs unauth pass first,
    # then one pass per identity for auth-capable tools.
    identities: List[ReconIdentity] = Field(default_factory=list)

class HostResult(BaseModel):
    value: str
    source_tool: str

class PortResult(BaseModel):
    host: str
    number: int
    protocol: str
    state: str
    source_tool: str

class ParameterResult(BaseModel):
    name: str
    location: str = "query"
    param_type: str = "text"
    example_value: Optional[str] = None


class EndpointResult(BaseModel):
    host: str
    url: str
    method: str
    source_tool: str
    parameters: List[ParameterResult] = Field(default_factory=list)
    # Which authenticated identity discovered this endpoint; None means unauth.
    identity_label: Optional[str] = None

class FindingResult(BaseModel):
    """A vulnerability match a scanner reported at an endpoint.

    Kept separate from EndpointResult: the endpoint is the asset, the finding is
    the issue. Before this, nuclei's matches were folded into ``notes`` and the
    graph held an Endpoint but no Finding, so the investigation's findings list
    came back empty on an application the scanner had flagged.
    """
    host: str
    url: str
    method: str
    source_tool: str
    vuln_type: str
    severity: str
    title: str
    description: str = ""
    template_id: str = ""
    evidence: Optional[str] = None

class ToolResults(BaseModel):
    hosts: List[HostResult] = []
    ports: List[PortResult] = []
    endpoints: List[EndpointResult] = []
    findings: List[FindingResult] = []
    # Caveats about this tool's own output: what was filtered out and why.
    # Without somewhere to put them, a parser that discards results has to do
    # it silently, and "fuzzed, found nothing" is indistinguishable from
    # "never ran".
    notes: List[str] = []
    # How the container exited. A deadline stop means the scan ran and was
    # cut off -- keep the partial output, do not retry the same budget. An
    # OOM kill means the same command against the same limit fails again.
    # Both are set by ReconTool.run from the spawner's abort exceptions, so
    # the orchestrator can decide without inspecting logs.
    timed_out: bool = False
    oom_killed: bool = False

class ReconSessionStatus(BaseModel):
    session_id: str
    investigation_id: str = Field(..., validation_alias=AliasChoices("investigation_id", "program_id"))
    status: str
    tool_statuses: Dict[str, ToolStatus]
    progress: float
    current_tool: Optional[str] = None
    logs: List[str] = []

    @computed_field
    @property
    def program_id(self) -> str:
        return self.investigation_id

class ReconSessionResults(BaseModel):
    session_id: str
    results: ToolResults
