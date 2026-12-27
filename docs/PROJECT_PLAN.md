# BreachPoint — Project Plan & Modular Roadmap

> **SWE 4506 — Design Project I** | Team 9  
> Supervisor: Imtiaj Ahmed Chowdhury | Islamic University of Technology

---

## Table of Contents

1. [Project Summary](#1-project-summary)
2. [Current State of the Codebase](#2-current-state-of-the-codebase)
3. [Full Feature List](#3-full-feature-list)
4. [Module Breakdown](#4-module-breakdown)
5. [Implementation Roadmap (Week-by-Week)](#5-implementation-roadmap-week-by-week)
6. [Technical Stack Reference](#6-technical-stack-reference)
7. [Architecture Diagram](#7-architecture-diagram)

---

## 1. Project Summary

**BreachPoint** is an automated web vulnerability assessment platform. Given a target (IP, domain, or URL) and a CVE identifier, the system discovers hosts and services, fingerprints the technology stack, uses an AI agent (LangGraph + LLM) to research the vulnerability and find relevant PoCs, executes controlled verification inside a sandboxed lab environment, and delivers a structured report with severity scores and remediation recommendations.

The platform targets security professionals, IT administrators, and educational environments. It is designed around a modular architecture — each vulnerability is a plug-in module that can be added without changing the core system.

---

## 2. Current State of the Codebase

The existing code covers **Weeks 5–6** of the proposal timeline. The scanner is a fully functional Python CLI tool.

### What is Done ✅

| Component | File(s) | Description |
|-----------|---------|-------------|
| Lab environment | `code/lab/docker-compose.yml`, `lab/scanner/Dockerfile` | Juice Shop target + scanner container on isolated `breach-lab` Docker network |
| Configuration system | `scanner/config/settings.py` | `.env` loading, all `BREACHPOINT_*` env vars, type-safe with `ConfigError` |
| Data models | `scanner/models/scan_result.py` | 5 Pydantic models: `ScanResult`, `HostResult`, `ServiceResult`, `HttpFingerprint`, `TechnologyResult` |
| Target validation | `scanner/discovery/target_validator.py` | Accepts IP, CIDR (≤16 hosts), hostname, `http(s)://` URL |
| Scope enforcement | `scanner/discovery/scope.py` | Allowlist of CIDRs; blocks out-of-scope targets; resolves hostnames before checking |
| Host discovery | `scanner/discovery/host_discovery.py` | `nmap -sn` wrapper; used for CIDR targets |
| Port scanning | `scanner/discovery/port_scanner.py` | `nmap -sT -Pn` wrapper |
| Service detection | `scanner/discovery/service_detection.py` | `nmap -sV --version-light` wrapper; runs only on open ports |
| nmap runner | `scanner/utils/nmap_runner.py` | Shared nmap execution layer with error propagation and timeout handling |
| nmap XML import | `scanner/utils/nmap_parser.py` | Parses existing nmap XML reports into `ScanResult` JSON |
| HTTP fingerprinting | `scanner/fingerprint/http_fingerprint.py` | `httpx` GET; collects headers, cookies, title, meta, script URLs |
| Technology detection | `scanner/fingerprint/technology_detector.py` | Regex matching against signatures; confidence scoring; `implies` chain |
| Technology signatures | `scanner/fingerprint/signatures.py` | 14 technologies: Juice Shop, WordPress, Drupal, Joomla, Apache, nginx, IIS, Express, Laravel, ASP.NET, Angular, PHP, Java, Node.js |
| Service fingerprint orchestration | `scanner/fingerprint/service_fingerprint.py` | Ties HTTP fetch, detection, script/probe version enrichment together |
| CLI + pipeline | `scanner/main.py` | Full end-to-end pipeline; `run_nmap_assessment()` and `load_nmap_xml_report()` |

### What is NOT Started ❌

- AI agent (LangGraph + LLM)
- CVE/NVD lookup and vulnerability research
- PoC discovery, analysis, and controlled execution
- FastAPI backend and REST API
- PostgreSQL database and SQLAlchemy models
- Next.js frontend dashboard
- User authentication
- Target management UI
- Scan history and comparison
- PDF/CSV report generation
- Automated tests

### Known Issues / Technical Debt 🔧

| Issue | Location | Fix Needed |
|-------|----------|------------|
| `fingerprint/_init_.py` typo | `fingerprint/` | Rename to `__init__.py` |
| `httpx` missing from `requirements.txt` | `requirements.txt` | Add `httpx` and pin all versions |
| No redirect following | `http_fingerprint.py` | Set `follow_redirects=True` or handle 301/302 |
| CPE strings not captured | `service_detection.py`, `nmap_parser.py` | Add CPE field — needed for CVE matching |
| `--skip-host-discovery` returns all 14 IPs as `state: unknown` | `main.py` | Filter unreachable IPs |
| Synchronous / blocking | All scanner code | Needs async + background jobs for FastAPI integration |
| `code/README.md` is empty | `code/README.md` | Write setup + run instructions |

---

## 3. Full Feature List

### Core Features (from Proposal)

#### 3.1 User Authentication and Dashboard
- User registration and login (session-based or JWT)
- Centralized dashboard: registered targets, recent scans, open findings
- Role-based access (admin, analyst)

#### 3.2 Target Management
- Add/edit/remove targets (IP, CIDR, domain, URL)
- Manual targets and auto-discovered targets
- Authorization confirmation ("I am authorized to scan this target")
- Target grouping / tagging

#### 3.3 Automated Asset and Service Discovery
- Nmap-based host discovery for CIDR ranges
- Port scanning with configurable port lists
- Service and version detection (`nmap -sV`)
- Persist discovered assets to the database
- **Already partially built** — the CLI does this end-to-end

#### 3.4 Technology Fingerprinting
- HTTP header analysis (server, x-powered-by, etc.)
- Cookie-based detection
- HTML meta/title analysis
- JavaScript bundle version extraction
- API probe-based version detection (e.g., `/rest/admin/application-version`)
- Implied technology chain (Express → Node.js)
- CPE string capture from nmap for CVE matching
- **Already partially built** — signatures need expansion

#### 3.5 AI-Powered Vulnerability Assessment Agent
- LangGraph-based agent workflow with state management
- LLM integration: OpenAI API, Gemini API, local OLLAMA/QWEN models (selectable)
- Vulnerability research: query NVD/CVE databases for the selected CVE
- Extract affected conditions (software, version ranges, configurations)
- Determine whether target matches affected conditions
- Coordinate scanner tools (call discovery, fingerprinting) as agent tools
- Adaptive re-investigation when new information is found
- Accept and interpret guidance from security professionals

#### 3.6 PoC Discovery and Analysis
- Search public sources for CVE-specific PoC implementations
- Extract PoC metadata: language, dependencies, target conditions, parameters
- Analyze PoC compatibility with the detected target environment
- Review and approval gate before PoC execution
- Prioritize documented/existing PoCs over auto-generated exploit code

#### 3.7 Controlled Vulnerability Verification
- Sandboxed execution environment (Docker) for PoC runs
- Target validation before execution (must be in lab scope or explicitly authorized)
- Resource and execution limits
- Evidence collection: responses, screenshots, version matches
- Classify result: **Confirmed / Potentially Vulnerable / Not Affected / Inconclusive**

#### 3.8 Vulnerability Classification and Evidence
- CVSS score display for each finding
- CWE classification
- Supporting evidence attached to each finding (version info, config details, test responses)
- Remediation recommendations

#### 3.9 Scan History and Report Generation
- Full scan history per target
- Side-by-side comparison across scans
- Report content: target, date, findings, severity, evidence, remediation
- Export formats: PDF and CSV

#### 3.10 Flexible LLM Selection
- Configuration UI/env var to choose LLM provider
- Cloud options: OpenAI, Gemini
- Local options: Ollama (QWEN3, Llama, etc.)
- Data privacy consideration: local LLMs keep data inside infrastructure

---

## 4. Module Breakdown

The project is divided into **7 implementation modules**. Each module has clear inputs, outputs, and deliverables so the team can work on them in parallel or sequentially.

---

### Module 0 — Foundation Fixes & Cleanup
**Goal:** Get the existing code into a stable, deployable state before building on top of it.

**Tasks:**
- [ ] Rename `fingerprint/_init_.py` → `__init__.py`
- [ ] Update `requirements.txt`: add `httpx`, `requests`; pin all versions
- [ ] Add `redirect_following` logic to `http_fingerprint.py`
- [ ] Add CPE string capture in `service_detection.py` and `nmap_parser.py`
- [ ] Write `code/README.md` with setup, lab start, and CLI usage instructions
- [ ] Add `pytest` test structure (`tests/unit/`, `tests/integration/`) with at least smoke tests for `target_validator`, `scope`, and `technology_detector`
- [ ] Expand `TECHNOLOGY_SIGNATURES` — add at least 10 more (Spring Boot, Django, Flask, React, Vue, Ruby on Rails, Tomcat, Caddy, Traefik, Nextcloud)
- [ ] Fix `--skip-host-discovery` to filter `state: unknown` hosts that have no open ports

**Outputs:** Stable, tested scanner CLI. Passes all unit tests. `requirements.txt` is complete and pinned.

---

### Module 1 — Backend API (FastAPI + PostgreSQL)
**Goal:** Create the application server that the frontend, scanner, and agent will all communicate through.

**Tasks:**
- [ ] Initialize FastAPI project under `code/backend/`
- [ ] Define SQLAlchemy models in `code/backend/models/`:
  - `User` (id, email, password_hash, role, created_at)
  - `Target` (id, owner_id, label, type, value, authorized, created_at)
  - `Scan` (id, target_id, cve_id, status, started_at, finished_at, scan_result_json)
  - `Finding` (id, scan_id, status, cvss_score, evidence_json, remediation)
  - `ScanEvent` (id, scan_id, timestamp, event_type, message) — for live progress
- [ ] Set up Alembic migrations
- [ ] Configure PostgreSQL connection (via `DATABASE_URL` env var)
- [ ] Write REST endpoints:
  - `POST /auth/register`, `POST /auth/login`, `POST /auth/logout`
  - `GET/POST /targets`, `GET/PUT/DELETE /targets/{id}`
  - `POST /scans` (create + enqueue), `GET /scans`, `GET /scans/{id}`
  - `GET /scans/{id}/events` (SSE or WebSocket for live progress)
  - `GET /findings`, `GET /findings/{id}`
  - `GET /reports/{scan_id}` (PDF/CSV generation trigger)
- [ ] Background task runner (FastAPI BackgroundTasks or Celery) to run assessments asynchronously
- [ ] Wire existing `run_nmap_assessment()` as a background task callable from the API
- [ ] Add `Dockerfile` for the backend service
- [ ] Add `backend` service to `docker-compose.yml`

**Outputs:** Running FastAPI server at `localhost:8000`. All CRUD endpoints functional. Scanner CLI callable via API. Database persists scan results.

---

### Module 2 — User Interface (Next.js Dashboard)
**Goal:** Build the web frontend that security professionals use to interact with BreachPoint.

**Tasks:**
- [ ] Initialize Next.js project under `code/frontend/`
- [ ] Configure Tailwind CSS (or a component library like shadcn/ui)
- [ ] Authentication pages: Login, Register
- [ ] Protected route guard (JWT/session)
- [ ] Dashboard page: summary cards (total targets, active scans, open findings)
- [ ] Targets page: list, add, edit, delete targets; authorization checkbox
- [ ] New Scan page: select target, enter CVE ID, pick LLM provider, submit
- [ ] Scan Detail page:
  - Live progress feed (SSE/WebSocket from `/scans/{id}/events`)
  - Service/technology summary from fingerprinting
  - Agent activity log (what the agent researched, what PoC it selected)
  - Final finding card: Confirmed / Potentially Vulnerable / Not Affected / Inconclusive
  - Evidence section (collapsible)
  - Remediation recommendations
- [ ] Scan History page: list of past scans, filter by target/CVE/status
- [ ] Report download buttons (PDF, CSV)
- [ ] Settings page: LLM provider selection, API key configuration
- [ ] Add `frontend` service to `docker-compose.yml`

**Outputs:** Functional web UI accessible at `localhost:3001` (or similar). All pages render. Can trigger a scan and watch progress live.

---

### Module 3 — AI Agent Core (LangGraph)
**Goal:** Build the central AI agent that coordinates the vulnerability assessment process.

**Tasks:**
- [ ] Initialize agent module under `code/agent/`
- [ ] Install LangGraph, LangChain, and LLM client libraries (OpenAI, `google-generativeai`, `ollama`)
- [ ] Define agent state schema (`AgentState`) in LangGraph:
  - `cve_id`, `target_info`, `fingerprint_data`
  - `vulnerability_info` (CVE description, affected conditions, CVSS)
  - `poc_candidates` (list of discovered PoCs)
  - `selected_poc`, `verification_plan`
  - `verification_result`, `finding_status`, `evidence`
  - `messages` (conversation history), `human_guidance` (optional input)
- [ ] Build agent graph nodes:
  - `load_target_data` — fetch fingerprint results from the database
  - `research_vulnerability` — call NVD/CVE APIs to get CVE details
  - `analyze_affected_conditions` — LLM determines if target matches vulnerability conditions
  - `discover_pocs` — search ExploitDB, GitHub, Packet Storm for PoC code
  - `analyze_poc` — LLM reads PoC, extracts requirements, checks compatibility
  - `plan_verification` — LLM decides the test approach
  - `request_approval` — human-in-the-loop node when PoC execution requires approval
  - `execute_verification` — invoke the controlled execution environment
  - `analyze_results` — LLM interprets test output, classifies finding
  - `generate_remediation` — LLM writes remediation steps
- [ ] Define graph edges and conditional routing (e.g., "no compatible PoC found → classify as Potentially Vulnerable")
- [ ] Implement LLM provider switching via config (`BREACHPOINT_LLM_PROVIDER`, `BREACHPOINT_OPENAI_API_KEY`, `BREACHPOINT_OLLAMA_HOST`)
- [ ] Expose agent as a callable function: `run_assessment(scan_id, cve_id, target_id) -> AgentResult`
- [ ] Wire agent invocation into the FastAPI background task (Module 1)

**Outputs:** Agent runs end-to-end for a known CVE against Juice Shop in the lab. State transitions are logged to `ScanEvent`. Final `AgentResult` is saved as a `Finding`.

---

### Module 4 — CVE Research & PoC Discovery Tools
**Goal:** Give the agent tools to look up vulnerability information and find proof-of-concept code.

**Tasks:**
- [ ] Build `code/agent/tools/nvd_lookup.py`:
  - Query [NVD API v2](https://nvd.nist.gov/developers/vulnerabilities) by CVE ID
  - Extract: description, CVSS v3 score/vector, CWE IDs, affected CPEs, references
  - Cache results in the database to avoid repeat API calls
- [ ] Build `code/agent/tools/cve_details.py`:
  - Supplement NVD with additional sources (CVE.org, vendor advisories via URL fetch)
- [ ] Build `code/agent/tools/poc_finder.py`:
  - Search GitHub via GitHub API for repositories mentioning the CVE
  - Search ExploitDB via their public CSV/API
  - Search Packet Storm (web scraping or RSS)
  - Return: URL, title, language, description, stars/forks (for GitHub)
- [ ] Build `code/agent/tools/poc_fetcher.py`:
  - Fetch PoC source code (up to a size limit)
  - Extract: requirements, imports, CLI arguments, hardcoded conditions
  - Return structured summary to the agent for LLM analysis
- [ ] Register all tools with LangGraph using the `@tool` decorator
- [ ] Add rate limiting and error handling for all external API calls

**Outputs:** Agent can look up any CVE from NVD and return structured data. Agent can find and fetch PoC code for a given CVE. All tools are testable in isolation.

---

### Module 5 — Controlled Verification Environment
**Goal:** Safely execute PoC code against lab targets with restrictions, collect evidence.

**Tasks:**
- [ ] Design execution sandbox:
  - Dedicated Docker container (`verifier` service) with no internet access (`internal: true` on the network)
  - Resource limits: CPU, memory, time
  - Only the lab network is reachable
  - No persistent storage between runs
- [ ] Build `code/agent/tools/verifier.py`:
  - Accepts: PoC code (string or file), target, parameters
  - Validates target is within lab scope (calls `authorize_target()`)
  - Writes PoC to a temp directory, executes in the sandbox via Docker exec
  - Captures stdout, stderr, exit code, and any file artifacts
  - Returns: `VerificationResult(success, output, evidence, error)`
- [ ] Build `code/agent/tools/evidence_collector.py`:
  - HTTP response capture (status, headers, body snippets)
  - Version confirmation evidence
  - Screenshot capture (optional, for web vulnerabilities)
  - Write evidence files to `code/lab/evidence/`
- [ ] Add `verifier` service to `docker-compose.yml`
- [ ] Implement approval gate: agent pauses and emits a `ScanEvent` of type `approval_required`; FastAPI exposes `POST /scans/{id}/approve` and `POST /scans/{id}/reject`; frontend shows an approval prompt
- [ ] Test against Juice Shop with a known exploitable condition

**Outputs:** PoC code runs in a sandboxed container. Evidence is collected and stored. Approval gate works from the UI. Juice Shop test produces a "Confirmed" finding.

---

### Module 6 — Reporting and Final Integration
**Goal:** Generate polished reports and wire all modules into a complete, working system.

**Tasks:**
- [ ] Build `code/backend/reports/pdf_generator.py`:
  - Use `reportlab` or `weasyprint` to generate PDF reports
  - Include: target info, scan date, CVE summary, CVSS score, finding status, evidence, remediation steps
  - Embed the BreachPoint logo/branding
- [ ] Build `code/backend/reports/csv_exporter.py`:
  - Flatten findings into a CSV row per finding
  - Include columns: scan_id, target, cve_id, status, cvss_score, detected_product, detected_version, evidence_summary, remediation
- [ ] Add `/reports/{scan_id}.pdf` and `/reports/{scan_id}.csv` endpoints to FastAPI
- [ ] Connect PDF/CSV download buttons in the frontend (Module 2)
- [ ] Scan history and comparison:
  - Frontend page shows all past scans for a target
  - Highlight status changes between scans (e.g., previously Confirmed → now Not Affected after a patch)
- [ ] End-to-end integration test:
  - Start all Docker services
  - Log in, add Juice Shop as a target
  - Start a scan for a known CVE
  - Watch agent progress on the live feed
  - Approve PoC execution
  - View the finding and download the PDF report
- [ ] Final documentation:
  - `code/README.md` — full setup, running, and usage guide
  - `docs/architecture.md` — system architecture with diagrams
  - `docs/adding-a-cve-module.md` — how to add support for a new CVE
  - Final project report (PDF)

**Outputs:** Complete, working platform. Demonstration scenario passes end-to-end. PDF and CSV reports download correctly. All documentation is written.

---

## 5. Implementation Roadmap (Week-by-Week)

Mapped against the proposal's timeline (Weeks 4–14).

| Week | Proposal Focus | Module | Key Deliverables |
|------|---------------|--------|-----------------|
| **4** (done) | Planning, CVE selection, architecture | — | Proposal approved, CVE chosen, repo initialized |
| **5** (done) | Lab environment setup | 0 partial | Docker Compose lab running; Juice Shop accessible |
| **6** (done) | Discovery and fingerprinting | 0 partial | CLI scans a target; nmap + HTTP fingerprinting working |
| **7** | Foundation fixes + Backend scaffold | **0 + 1** | Bugs fixed; FastAPI server starts; DB migrations run |
| **8** | AI agent foundation | **1 + 3** | LangGraph agent state defined; first nodes wired; API can enqueue a scan |
| **9** | CVE research + PoC discovery | **4** | NVD lookup works; PoC finder returns results for chosen CVE |
| **10** | PoC analysis + test planning | **3 + 4** | Agent decides whether target is vulnerable; PoC selected and analyzed |
| **11** | Controlled verification | **5** | Sandbox container running; PoC executes in lab; evidence collected |
| **12** | Dashboard + scan integration | **2 + 1** | UI shows scan progress live; agent logs visible; finding displayed |
| **13** | Testing + report generation | **6** | PDF/CSV reports working; tested on patched and vulnerable Juice Shop |
| **14** | Final polish + documentation | **6** | Full end-to-end demo ready; all docs written; final report submitted |

---

## 6. Technical Stack Reference

| Layer | Technology | Purpose |
|-------|-----------|---------|
| **Frontend** | Next.js, Tailwind CSS | Web dashboard and user interface |
| **Backend API** | Python, FastAPI | REST API, background tasks, authentication |
| **AI Agent** | LangGraph | Agent workflow, state machine, conditional execution |
| **LLM (cloud)** | OpenAI API, Gemini API | Reasoning, vulnerability analysis, planning |
| **LLM (local)** | Ollama (QWEN3, Llama) | Privacy-preserving alternative to cloud LLMs |
| **Scanner** | Python, python-nmap | Host discovery, port scan, service detection |
| **HTTP Fingerprint** | httpx | Web server identification, technology detection |
| **Web Security** | OWASP ZAP | Supporting web application security assessment |
| **Database** | PostgreSQL | Targets, scans, findings, evidence |
| **ORM** | SQLAlchemy + Alembic | Database interaction and schema migrations |
| **Containerization** | Docker, Docker Compose | Lab isolation, service orchestration |
| **Vuln Data** | NVD API, CVE.org | CVE metadata, CVSS scores, affected CPEs |
| **PoC Sources** | GitHub API, ExploitDB | PoC discovery and retrieval |

---

## 7. Architecture Diagram

```
┌─────────────────────────────────────────────────────────────────────┐
│                        User (Browser)                               │
│                       Next.js Frontend                              │
│         Dashboard │ Targets │ Scans │ Findings │ Reports            │
└──────────────────────────┬──────────────────────────────────────────┘
                           │ HTTP / WebSocket
┌──────────────────────────▼──────────────────────────────────────────┐
│                      FastAPI Backend                                │
│   Auth │ Targets │ Scans │ Findings │ Reports │ Approvals           │
│                   Background Task Runner                             │
└──────────┬────────────────────────┬────────────────────────────────┘
           │                        │
           ▼                        ▼
┌──────────────────────┐  ┌────────────────────────────────────────┐
│   PostgreSQL DB       │  │          AI Assessment Agent           │
│  Users / Targets     │  │         (LangGraph + LLM)              │
│  Scans / Findings    │  │                                        │
│  Scan Events         │  │  research_vulnerability                │
└──────────────────────┘  │  → analyze_affected_conditions         │
                          │  → discover_pocs                       │
                          │  → analyze_poc                         │
                          │  → [approval gate]                     │
                          │  → execute_verification                │
                          │  → analyze_results                     │
                          │  → generate_remediation                │
                          └─────────┬──────────────────────────────┘
                                    │ calls tools
                    ┌───────────────┼──────────────────┐
                    ▼               ▼                  ▼
         ┌──────────────┐  ┌──────────────┐  ┌──────────────────┐
         │   Scanner    │  │  CVE / NVD   │  │  PoC Verifier    │
         │   Module     │  │   Tools      │  │  (Docker sandbox)│
         │  (nmap +     │  │              │  │                  │
         │  httpx)      │  │  NVD API     │  │  Executes PoC    │
         │              │  │  ExploitDB   │  │  Collects        │
         │  Discovery   │  │  GitHub API  │  │  Evidence        │
         │  Fingerprint │  │  PoC Fetcher │  │                  │
         └──────┬───────┘  └──────────────┘  └──────────────────┘
                │
                ▼
    ┌────────────────────┐
    │   Lab Network      │
    │  (breach-lab)      │
    │                    │
    │  ┌─────────────┐   │
    │  │ Juice Shop  │   │
    │  │ (target)    │   │
    │  └─────────────┘   │
    └────────────────────┘
```

---

## Module Priority Order

If the team can only finish some modules, complete them in this order:

1. **Module 0** — Bugs must be fixed before anything is built on top
2. **Module 1** — Backend is the backbone everything else connects to
3. **Module 3** — The AI agent is the core differentiator of the project
4. **Module 4** — Agent tools (CVE lookup, PoC discovery) make the agent functional
5. **Module 2** — Frontend makes the system demonstrable
6. **Module 5** — Controlled verification is the most complex; a "Potentially Vulnerable" classification without it is still valid
7. **Module 6** — Reports and final polish

> Even without Module 5 (sandboxed execution), the system can classify a target as **Potentially Vulnerable** based on version matching alone. This is a valid and useful result, and demonstrated in the proposal as the minimum acceptable outcome.
