# Module 3 — AI Agent Core: Implementation Plan

> Covers proposal Weeks 8–10.  
> Prerequisite: Module 0 (done) and the existing backend (FastAPI + DB already built).

---

## 1. What we're building

The AI agent is the brain of BreachPoint. When a user submits a scan with a CVE ID, the agent takes over after the nmap/fingerprint phase and does the following in sequence:

1. Reads the fingerprint results (what technology + version is running on the target)
2. Looks up the CVE from NVD to get the description, affected versions, and CVSS score
3. Decides whether the detected technology even matches the CVE's affected conditions
4. Searches public sources for existing PoC code for that CVE
5. Reads and analyzes the PoC — what does it need, is it compatible with this target?
6. Plans the verification approach
7. Pauses and asks for human approval before executing anything
8. Executes the PoC in the sandbox (Module 5 — not in this module)
9. Classifies the finding: Confirmed / Potentially Vulnerable / Not Affected / Inconclusive
10. Writes remediation steps
11. Saves the `Finding` record to the database

This module covers steps **1–7 and 9–11**. Step 8 (sandboxed execution) is Module 5.  
Until Module 5 is built, the agent stops at step 6 and classifies as **Potentially Vulnerable** when conditions match without execution.

---

## 2. Technology choices

| Need | Library | Why |
|------|---------|-----|
| Agent workflow | **LangGraph** (`langgraph`) | State machine with conditional edges, human-in-the-loop node, streaming |
| LLM client | **LangChain** (`langchain`, `langchain-openai`, `langchain-google-genai`) | Unified interface across providers |
| Local LLM | **Ollama** (`langchain-community` with Ollama) | Privacy-first option for local QWEN3 / Llama |
| NVD API | `httpx` (already installed) | Direct REST calls to `api.nvd.nist.gov` |
| PoC search | `httpx` + GitHub API | Search repos mentioning the CVE |
| Saving findings | `sqlmodel` (already in backend) | Reuse existing DB session |

---

## 3. Where the code lives (folder structure)

The agent is a new top-level package `agent/` sitting alongside `scanner/` and `backend/` inside `code/`.

```
code/
├── scanner/            ← existing (untouched)
├── backend/            ← existing (we add one call in scan_runner.py)
├── agent/              ← NEW — everything in this module
│   ├── __init__.py
│   ├── graph.py            Part 1 — LangGraph graph definition
│   ├── state.py            Part 1 — AgentState dataclass
│   ├── runner.py           Part 1 — entry point called by scan_runner
│   ├── nodes/
│   │   ├── __init__.py
│   │   ├── load_context.py     Part 2 — read fingerprint from DB
│   │   ├── research_cve.py     Part 3 — NVD lookup + LLM analysis
│   │   ├── match_target.py     Part 3 — does target match affected conditions?
│   │   ├── discover_pocs.py    Part 4 — search GitHub/ExploitDB
│   │   ├── analyze_poc.py      Part 4 — LLM reads PoC, checks compatibility
│   │   ├── plan_verification.py Part 4 — decide how to verify
│   │   ├── request_approval.py Part 4 — human-in-the-loop pause
│   │   ├── classify_finding.py Part 5 — write Finding to DB
│   │   └── generate_remediation.py Part 5 — LLM writes remediation
│   ├── tools/
│   │   ├── __init__.py
│   │   ├── nvd_client.py       Part 3 — NVD REST API wrapper
│   │   └── poc_finder.py       Part 4 — GitHub API search + file fetch
│   └── llm.py              Part 2 — LLM provider factory
├── tests/
│   └── unit/
│       └── agent/              ← tests added per part
└── requirements-agent.txt  Part 1 — agent-specific deps
```

---

## 4. How the agent plugs into the existing system

The existing `scan_runner.py` already:
1. Creates a `Scan` row in the DB
2. Runs `run_nmap_assessment()` → saves `scan_result_json`
3. Emits `ScanEvent` rows for the SSE feed

After step 2, we add one call:

```python
# scan_runner.py (addition — not a rewrite)
from agent.runner import run_agent_assessment

if scan.cve_id:
    run_agent_assessment(scan_id=scan.id, cve_id=scan.cve_id)
```

The agent reads `scan.scan_result_json`, does its work, and writes:
- `ScanEvent` rows (the frontend live-feed already reads these)
- One `Finding` row at the end

No changes to the API, no changes to the DB schema. Everything fits into what's already there.

---

## 5. The parts

---

### Part 1 — Scaffold: state, graph skeleton, LLM factory, requirements

**Goal:** Get the agent package importable and runnable end-to-end with placeholder nodes. Proves the wiring works before any real logic.

**Files to create:**
- `agent/__init__.py`
- `agent/state.py`
- `agent/llm.py`
- `agent/graph.py`
- `agent/runner.py`
- `agent/nodes/__init__.py`
- `requirements-agent.txt`

**`agent/state.py`** — `AgentState` is a TypedDict (LangGraph's preferred state format). All fields are optional so nodes can be added incrementally.

```python
# Every field the agent can read or write.
# Nodes update only the keys they own; LangGraph merges the rest.

class AgentState(TypedDict, total=False):
    # Inputs
    scan_id: int
    cve_id: str
    target_info: dict          # from scan_result_json

    # CVE research
    cve_details: dict          # from NVD: description, cvss, affected CPEs
    affected_conditions: str   # LLM-extracted plain text summary

    # Target matching
    target_matches: bool | None   # True / False / None (inconclusive)
    match_reasoning: str

    # PoC discovery
    poc_candidates: list[dict]    # [{url, title, language, source}, ...]
    selected_poc: dict | None

    # PoC analysis
    poc_analysis: dict            # {compatible, requirements, reasoning}
    verification_plan: str

    # Human approval
    approval_status: str          # "pending" | "approved" | "rejected"

    # Execution (Module 5)
    verification_result: dict | None

    # Finding
    finding_status: str           # "confirmed" | "potentially_vulnerable" | "not_affected" | "inconclusive"
    cvss_score: float | None
    evidence: dict
    remediation: str

    # Control
    error: str | None
    messages: list                # LangChain message history for the LLM
```

**`agent/llm.py`** — returns the right LangChain LLM based on `BREACHPOINT_LLM_PROVIDER`:

```python
def get_llm() -> BaseChatModel:
    provider = os.environ.get("BREACHPOINT_LLM_PROVIDER", "openai").lower()
    if provider == "openai":
        return ChatOpenAI(model=os.environ.get("BREACHPOINT_OPENAI_MODEL", "gpt-4o-mini"))
    elif provider == "gemini":
        return ChatGoogleGenerativeAI(model=...)
    elif provider == "ollama":
        return ChatOllama(model=os.environ.get("BREACHPOINT_OLLAMA_MODEL", "qwen3"))
    raise ValueError(f"Unknown LLM provider: {provider}")
```

**`agent/graph.py`** — defines the full graph with all nodes and edges, but most nodes are stubs initially. The graph structure does not change as we add logic — only the node functions get filled in.

```
load_context
    ↓
research_cve
    ↓
match_target ──→ [not_affected] ──→ classify_finding ──→ generate_remediation ──→ END
    ↓ [matches or inconclusive]
discover_pocs ──→ [no pocs found] ──→ classify_finding
    ↓
analyze_poc ──→ [incompatible] ──→ classify_finding
    ↓
plan_verification
    ↓
request_approval ──→ [rejected] ──→ classify_finding
    ↓ [approved]
execute_verification  ← (Module 5; stub returns None for now)
    ↓
classify_finding
    ↓
generate_remediation
    ↓
END
```

**`agent/runner.py`** — the single function called from `scan_runner.py`:

```python
def run_agent_assessment(scan_id: int, cve_id: str) -> None:
    graph = build_graph()
    initial_state = {"scan_id": scan_id, "cve_id": cve_id}
    graph.invoke(initial_state)
```

**`requirements-agent.txt`:**
```
-r requirements.txt
langgraph>=0.2,<1.0
langchain>=0.3,<1.0
langchain-openai>=0.2,<1.0
langchain-google-genai>=2.0,<3.0
langchain-community>=0.3,<1.0
```

**Tests for Part 1:**
- `tests/unit/agent/test_state.py` — AgentState can be constructed and updated
- `tests/unit/agent/test_llm.py` — `get_llm()` returns correct type for each provider env var (mock the import)
- `tests/unit/agent/test_graph.py` — graph compiles without error; stub nodes return expected state keys

**Done when:** `runner.run_agent_assessment(scan_id=1, cve_id="CVE-2021-44228")` runs without crashing, hits every stub node, and exits cleanly.

---

### Part 2 — `load_context` node

**Goal:** The first real node. Reads the scan from the database and extracts the fingerprint information the agent needs.

**File:** `agent/nodes/load_context.py`

**What it does:**
1. Opens a DB session and loads the `Scan` row by `scan_id`
2. Reads `scan.scan_result_json` (the nmap + HTTP fingerprint output)
3. Extracts from each service: `product`, `version`, `cpe`, `technologies` list
4. Builds a compact `target_info` dict: detected software names, versions, CPEs
5. Emits a `ScanEvent`: `"agent_started"` with a summary of what was detected
6. Returns `{"target_info": ...}` to merge into `AgentState`

**Input state keys used:** `scan_id`  
**Output state keys set:** `target_info`

**Example `target_info` structure:**
```json
{
  "hosts": [
    {
      "ip": "172.20.0.2",
      "services": [
        {
          "port": 3000,
          "product": "OWASP Juice Shop",
          "version": "17.1.1",
          "cpe": [],
          "technologies": ["Angular", "Express", "Node.js"]
        }
      ]
    }
  ],
  "summary": "OWASP Juice Shop 17.1.1 on Node.js/Express (port 3000)"
}
```

**Tests for Part 2:**
- Node returns correct `target_info` given a mock `scan_result_json`
- Emits a `ScanEvent` to the DB
- If scan not found → sets `error` and graph routes to END

---

### Part 3 — CVE research nodes: `research_cve` + `match_target`

**Goal:** Look up the CVE, then decide whether the target could be affected.

#### `agent/tools/nvd_client.py`

Thin wrapper around the NVD API v2. One public function:

```python
def get_cve(cve_id: str) -> dict:
    # GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-XXXX-XXXXX
    # Returns: description, cvss_v3_score, cvss_v3_vector, cwe_ids, affected_cpes, references
```

Handles: rate limiting (NVD allows 5 req/30s without an API key — use `BREACHPOINT_NVD_API_KEY` if set), network errors, CVE not found.

#### `agent/nodes/research_cve.py`

1. Calls `nvd_client.get_cve(state["cve_id"])`
2. Sends the raw CVE data to the LLM with this prompt:
   > "Given this CVE data, extract the affected conditions in plain English:
   > what software names, version ranges, and configurations are required for a system to be vulnerable?"
3. Saves the LLM's plain-text answer as `affected_conditions`
4. Emits `ScanEvent`: `"cve_researched"` with CVE title and CVSS score

**Input state keys:** `cve_id`  
**Output state keys:** `cve_details`, `affected_conditions`, `cvss_score`

#### `agent/nodes/match_target.py`

1. Sends both `affected_conditions` and `target_info["summary"]` to the LLM:
   > "Does this target match the affected conditions? Answer YES, NO, or UNCERTAIN, then explain."
2. Parses the answer into `target_matches: bool | None`
3. Emits `ScanEvent`: `"target_matched"` or `"target_not_matched"`

**Input state keys:** `affected_conditions`, `target_info`  
**Output state keys:** `target_matches`, `match_reasoning`

**Graph routing after `match_target`:**
- `target_matches == False` → go to `classify_finding` with `finding_status = "not_affected"`
- `target_matches == True` or `None` → go to `discover_pocs`

**Tests for Part 3:**
- `nvd_client` returns expected dict shape for a known CVE (use `pytest-httpx` to mock the HTTP response)
- `nvd_client` raises a clear error for a 404 (CVE not found)
- `research_cve` node sets `cve_details` and `affected_conditions` in state
- `match_target` node correctly routes to `not_affected` path when LLM says NO (mock LLM response)
- `match_target` node correctly routes to PoC path when LLM says YES

---

### Part 4 — PoC pipeline: `discover_pocs`, `analyze_poc`, `plan_verification`, `request_approval`

**Goal:** Find PoC code, check if it works against this target, plan the test, and pause for human approval.

#### `agent/tools/poc_finder.py`

Two functions:

```python
def search_github(cve_id: str) -> list[dict]:
    # GET https://api.github.com/search/repositories?q=CVE-XXXX-XXXXX
    # Returns list of {url, name, description, language, stars}
    # Uses BREACHPOINT_GITHUB_TOKEN if set (higher rate limit)

def fetch_poc_file(url: str, max_bytes: int = 50_000) -> str | None:
    # Fetches the raw content of a PoC file (e.g. raw.githubusercontent.com/...)
    # Returns text content or None on failure
```

#### `agent/nodes/discover_pocs.py`

1. Calls `poc_finder.search_github(state["cve_id"])`
2. Calls ExploitDB CSV search (ExploitDB publishes a `files_exploits.csv` with CVE cross-references)
3. Deduplicates and returns up to 5 candidates
4. Emits `ScanEvent`: `"pocs_discovered"` with count

**Input state keys:** `cve_id`  
**Output state keys:** `poc_candidates`

**Graph routing:**
- `len(poc_candidates) == 0` → `classify_finding` with `finding_status = "potentially_vulnerable"` (conditions match, no PoC available to verify)
- else → `analyze_poc`

#### `agent/nodes/analyze_poc.py`

1. Fetches the first PoC candidate's source code via `poc_finder.fetch_poc_file()`
2. Sends source code + `target_info` to the LLM:
   > "Analyze this PoC. What are its requirements (language, dependencies, target conditions)?
   > Is it compatible with the target described below? Can it be run safely in a sandboxed environment?"
3. Parses the answer into `poc_analysis: {compatible: bool, requirements: str, reasoning: str}`
4. Sets `selected_poc` if compatible
5. Emits `ScanEvent`: `"poc_analyzed"`

**Input state keys:** `poc_candidates`, `target_info`  
**Output state keys:** `selected_poc`, `poc_analysis`

**Graph routing:**
- `poc_analysis["compatible"] == False` → `classify_finding` with `finding_status = "potentially_vulnerable"`
- else → `plan_verification`

#### `agent/nodes/plan_verification.py`

Sends the LLM the full context (CVE, target, PoC analysis) and asks it to write a plain-English verification plan: what parameters to use, what response to look for, what constitutes a positive result.

**Input state keys:** `cve_details`, `target_info`, `selected_poc`, `poc_analysis`  
**Output state keys:** `verification_plan`

#### `agent/nodes/request_approval.py`

1. Saves a `ScanEvent` with `event_type = "approval_required"` and a message summarizing what will be executed and against what target.
2. Sets `approval_status = "pending"` in state.
3. The graph pauses here using LangGraph's `interrupt()` mechanism.

The backend needs a new endpoint `POST /scans/{id}/approve` and `POST /scans/{id}/reject` that resume the graph. These endpoints are added in this part (small addition to `scans.py`).

**Input state keys:** `selected_poc`, `verification_plan`, `target_info`  
**Output state keys:** `approval_status`

**Graph routing:**
- `approval_status == "rejected"` → `classify_finding` with `finding_status = "potentially_vulnerable"`
- `approval_status == "approved"` → `execute_verification` (stub until Module 5)

**Tests for Part 4:**
- `search_github` returns correct shape with mocked HTTP response
- `fetch_poc_file` returns None on non-200, text on 200
- `discover_pocs` node emits correct event and sets `poc_candidates`
- `analyze_poc` correctly routes when LLM says incompatible
- `plan_verification` sets `verification_plan` string in state
- `request_approval` emits `approval_required` event and pauses graph

---

### Part 5 — Classification and remediation: `classify_finding`, `generate_remediation`

**Goal:** Every path through the graph ends here. Write the final `Finding` row and emit a completion event.

#### `agent/nodes/classify_finding.py`

Determines `finding_status` from wherever it's called:
- Already set by routing decisions (`not_affected`, `potentially_vulnerable`)
- Set to `confirmed` after successful `execute_verification` (Module 5)
- Set to `inconclusive` if `target_matches == None` and no PoCs found

Then writes a `Finding` row to the database:
```python
Finding(
    scan_id=state["scan_id"],
    status=state["finding_status"],
    cvss_score=state.get("cvss_score"),
    evidence_json=state.get("evidence", {}),
    remediation=state.get("remediation"),  # filled in by next node
)
```

#### `agent/nodes/generate_remediation.py`

Sends the LLM: CVE description + CVSS score + finding status → asks for 3–5 concrete remediation steps.  
Updates the already-created `Finding` with the remediation text.  
Emits final `ScanEvent`: `"agent_completed"`.

**Tests for Part 5:**
- `classify_finding` writes correct `Finding` with right status for each routing path
- `generate_remediation` updates `Finding.remediation` and emits completion event
- Full graph integration test: run the full graph with mocked LLM and mocked NVD — verify a `Finding` is created with `finding_status = "potentially_vulnerable"` for a known-matching CVE

---

## 6. `.env` additions for the agent

Add these to `code/.env.example` (and `code/backend/.env.example`):

```bash
# --- AI Agent ------------------------------------------------------------------
# LLM provider: openai | gemini | ollama (default: openai)
BREACHPOINT_LLM_PROVIDER=openai

# OpenAI
BREACHPOINT_OPENAI_API_KEY=sk-...
BREACHPOINT_OPENAI_MODEL=gpt-4o-mini

# Google Gemini
BREACHPOINT_GEMINI_API_KEY=...
BREACHPOINT_GEMINI_MODEL=gemini-1.5-flash

# Ollama (local)
BREACHPOINT_OLLAMA_HOST=http://localhost:11434
BREACHPOINT_OLLAMA_MODEL=qwen3

# NVD API key (optional — without it you get 5 req/30s, with it 50 req/30s)
BREACHPOINT_NVD_API_KEY=...

# GitHub token for PoC search (optional — without it you get 60 req/hr, with it 5000 req/hr)
BREACHPOINT_GITHUB_TOKEN=ghp_...
```

---

## 7. Backend changes needed (small additions only)

### `scan_runner.py` — add agent invocation
After `run_nmap_assessment()` succeeds and `scan.cve_id` is set:
```python
if scan.cve_id:
    from agent.runner import run_agent_assessment
    run_agent_assessment(scan_id=scan.id, cve_id=scan.cve_id)
```

### `scans.py` — add approve/reject endpoints
```python
@router.post("/{scan_id}/approve", ...)
def approve_scan(scan_id: int, ...):
    # Resume the paused LangGraph with approval_status = "approved"

@router.post("/{scan_id}/reject", ...)
def reject_scan(scan_id: int, ...):
    # Resume the paused LangGraph with approval_status = "rejected"
```

These two endpoints are small and only needed once `request_approval` is built (Part 4).

---

## 8. Implementation order

| Part | What | Effort estimate |
|------|------|----------------|
| **1** | Scaffold: state, graph skeleton, LLM factory, requirements | 2–3 hours |
| **2** | `load_context` node — read fingerprint from DB | 1–2 hours |
| **3** | NVD client + `research_cve` + `match_target` nodes | 3–4 hours |
| **4** | PoC tools + `discover_pocs`, `analyze_poc`, `plan_verification`, `request_approval` | 4–5 hours |
| **5** | `classify_finding` + `generate_remediation` + integration test | 2–3 hours |

**Total: ~12–17 hours of focused work, spread across Weeks 8–10.**

Build strictly in order: each part's tests must pass before moving to the next.

---

## 9. Revised folder structure (full picture)

This is the target structure once frontend is added too. Everything lives inside `code/`.

```
code/
│
├── scanner/                    ← Python package: nmap + HTTP fingerprinting CLI
│   ├── config/
│   ├── discovery/
│   ├── fingerprint/
│   ├── models/
│   └── utils/
│
├── backend/                    ← Python package: FastAPI REST API
│   ├── app/
│   │   ├── core/               (config, security, deps)
│   │   ├── models/             (SQLModel DB tables)
│   │   ├── routers/            (HTTP endpoints)
│   │   ├── schemas/            (Pydantic request/response)
│   │   └── services/           (scan_runner, report_generator)
│   ├── migrations/             (Alembic)
│   ├── Dockerfile
│   ├── requirements.txt
│   └── .env.example
│
├── agent/                      ← Python package: LangGraph AI agent (THIS MODULE)
│   ├── nodes/                  (one file per graph node)
│   ├── tools/                  (NVD client, PoC finder)
│   ├── state.py
│   ├── graph.py
│   ├── runner.py
│   └── llm.py
│
├── frontend/                   ← Next.js app (Module 2 — not yet)
│   ├── src/
│   │   ├── app/                (Next.js App Router pages)
│   │   ├── components/
│   │   └── lib/                (API client, auth helpers)
│   ├── package.json
│   └── Dockerfile
│
├── lab/                        ← Docker lab environment
│   ├── docker-compose.yml      (juice-shop, scanner, backend, frontend)
│   ├── scanner/Dockerfile
│   └── evidence/               (PoC execution artifacts)
│
├── tests/
│   └── unit/
│       ├── agent/              ← NEW in this module
│       ├── test_nmap_parser.py
│       ├── test_scope.py
│       ├── test_target_validator.py
│       └── test_technology_detector.py
│
├── docs/
│   ├── Team9_Proposal_DP-I.pdf
│   ├── PROJECT_PLAN.md
│   └── MODULE3_AI_AGENT_PLAN.md   ← this file
│
├── requirements.txt            ← scanner runtime deps
├── requirements-dev.txt        ← test deps
├── requirements-agent.txt      ← agent deps (NEW in Part 1)
├── .env.example
├── .gitignore
└── README.md
```

> **Note on the current `lab/` location:** The `docker-compose.yml` currently lives at `code/lab/docker-compose.yml`. It stays there — it already references `../scanner`, `../backend`, etc. with paths relative to `code/`. When `frontend/` is added, we add a `frontend` service to that same compose file.

---

## 10. Quick reference — LangGraph patterns used

```python
# 1. Define the graph
from langgraph.graph import StateGraph, END
from agent.state import AgentState

builder = StateGraph(AgentState)
builder.add_node("load_context", load_context_node)
builder.add_node("research_cve", research_cve_node)
# ...

# 2. Conditional routing
def route_after_match(state: AgentState) -> str:
    if state.get("target_matches") is False:
        return "classify_finding"
    return "discover_pocs"

builder.add_conditional_edges("match_target", route_after_match)

# 3. Human-in-the-loop pause (Part 4)
from langgraph.types import interrupt
# Inside request_approval node:
def request_approval_node(state: AgentState) -> AgentState:
    interrupt({"message": "Approve PoC execution?"})
    return {"approval_status": "pending"}

# 4. Resume after approval
graph.invoke(state, config={"configurable": {"thread_id": scan_id}})
graph.update_state(config, {"approval_status": "approved"})
graph.invoke(None, config)   # resumes from where it paused
```

The LangGraph `MemorySaver` checkpointer is used so the graph state survives across the pause. The `thread_id` is the `scan_id` so each scan has its own graph instance.
