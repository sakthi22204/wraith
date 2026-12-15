# Wraith — Phase 2: Recon Orchestrator

The Recon Orchestrator service coordinates reconnaissance tasks by spawning multiple tool containers in parallel and streaming results to the `graph_db` service.

## Features
- Parallel tool execution using `asyncio`.
- Ephemeral Docker containers for each tool run.
- Resource limits on tool containers (512MB RAM, 0.5 CPU).
- Incremental data streaming to `graph_db`.
- Per-tool status tracking and overall progress.

## Supported Tools
- **Subfinder**: Subdomain enumeration.
- **HTTPX**: Live host probing and endpoint discovery.
- **Katana**: Web crawling and endpoint discovery.
- **Naabu**: Fast port scanning.

## Environment Variables
- `GRAPH_DB_URL`: Base URL for the `graph_db` service (default: `http://localhost:8001/api/v1`).
- `DOCKER_SOCKET`: Path to the Docker socket (default: `unix:///var/run/docker.sock`).
- `TOOL_TIMEOUT`: Timeout in seconds for each tool (default: `300`).

## API Usage

### 1. Start Reconnaissance
```bash
curl -X POST http://localhost:8002/api/v1/recon/start \
  -H "Content-Type: application/json" \
  -d '{
    "program_id": "YOUR_PROGRAM_ID",
    "domains": ["example.com", "test.com"]
  }'
```

### Authenticated multi-identity recon (IDOR/BOLA surface discovery)

Supply one or more identities; recon runs an unauth pass, then auth-capable tools (`katana`, `httpx`, `ffuf`, `nuclei`) run once per identity. Passive archive tools (`gau`, `waybackurls`) remain unauth-only. Discovered endpoints persist `identity_label` (e.g. `user_a`, `admin`) for later differential pairing; cookies/Authorization are redacted from stored evidence/logs while labels remain.

```bash
curl -X POST http://localhost:8002/api/v1/recon/start \
  -H "Content-Type: application/json" \
  -d '{
    "investigation_id": "YOUR_INVESTIGATION_ID",
    "domains": ["app.example.com"],
    "identities": [
      {"label": "user_a", "cookies": {"session": "<USER_A_SESSION>"}, "headers": {"Authorization": "Bearer <USER_A_TOKEN>"}},
      {"label": "user_b", "cookies": {"session": "<USER_B_SESSION>"}},
      {"label": "admin",  "headers": {"Authorization": "Bearer <ADMIN_TOKEN>"}}
    ]
  }'
```

`auth` (single legacy object) is still accepted and treated as identity `default`.

### 2. Check Session Status
```bash
curl http://localhost:8002/api/v1/recon/{session_id}/status
```

### 3. Get Combined Results
```bash
curl http://localhost:8002/api/v1/recon/{session_id}/results
```

## Running Tests
```bash
cd wraith/recon_orchestrator
pip install -r requirements.txt
PYTHONPATH=. pytest
```
