# BreachPoint Backend API

FastAPI and PostgreSQL/Supabase backend server for BreachPoint. It handles user authentication, authorized target management, background Nmap + HTTP fingerprint scan execution, live SSE progress streaming, vulnerability findings retrieval, and PDF/CSV report exports.

---

## Tech Stack

- **Framework:** FastAPI (`uvicorn`)
- **ORM & Migrations:** SQLModel + Alembic (`psycopg[binary]`)
- **Auth:** `bcrypt` password hashing + `PyJWT` Bearer tokens
- **Scanner Integration:** Calls `scanner.main.run_nmap_assessment()` from `code/scanner`
- **Reports:** `fpdf2` (PDF) and Python `csv` (UTF-8 CSV)

---

## What Is Implemented

### 1. Database & Models (`app/database.py`, `app/models/`, `migrations/`)
- Configured SQLModel engine and `get_session()` in `app/database.py` (normalizing `postgres://` and `postgresql://` URLs to `postgresql+psycopg://`).
- Set up Alembic (`alembic.ini`, `migrations/env.py`, and initial revision under `migrations/versions/`).
- Implemented all 5 database tables:
  - `User` (`id`, `email`, `password_hash`, `role`, `created_at`)
  - `Target` (`id`, `owner_id`, `label`, `type`, `value`, `authorized`, `created_at`)
  - `Scan` (`id`, `target_id`, `cve_id`, `status`, `started_at`, `finished_at`, `scan_result_json`)
  - `Finding` (`id`, `scan_id`, `status`, `cvss_score`, `evidence_json`, `remediation`)
  - `ScanEvent` (`id`, `scan_id`, `timestamp`, `event_type`, `message`)

### 2. Core Config, Security & Auth Dependencies (`app/core/`)
- `app/core/config.py`: Loads settings via `pydantic-settings` from `code/backend/.env` (with repo-root `.env` as fallback), adds `code/` to `sys.path` so `scanner` is importable, and parses `CORS_ORIGINS`.
- `app/core/security.py`: `hash_password`, `verify_password`, `create_access_token`, `decode_access_token`, and an in-memory `jti` token revocation store for logout.
- `app/core/deps.py`: `get_token_payload`, `get_current_user`, and `require_admin` dependencies.

### 3. REST Endpoints (`app/routers/`, `app/schemas/`, `app/main.py`)
- **Health:** `GET /`, `GET /health`
- **Auth (`/auth`):**
  - `POST /auth/register`: Creates a new user (`role="user"`), enforces unique lowercase email.
  - `POST /auth/login`: Verifies credentials and returns a JWT Bearer token + user profile.
  - `POST /auth/logout`: Revokes the current token's `jti`.
  - `GET /auth/me`: Returns the authenticated user's profile.
- **Targets (`/targets`):**
  - `GET /targets`: Lists targets owned by the current user (or all targets for `admin`).
  - `POST /targets`: Validates target format using `scanner.discovery.target_validator.validate_target()` (`ip`, `network`, `hostname`, `url`) and saves the target.
  - `GET /targets/{target_id}`, `PUT /targets/{target_id}`, `DELETE /targets/{target_id}`: Owner-scoped read, update, and delete (blocks deletion with `409` if scans exist).
- **Scans (`/scans`):**
  - `POST /scans`: Checks target ownership and `target.authorized == True`, creates a `queued` scan, logs a `queued` `ScanEvent`, enqueues `run_scan_job` via FastAPI `BackgroundTasks`, and returns `202 Accepted`.
  - `GET /scans`: Lists scans (filterable by `target_id` and `status`).
  - `GET /scans/{scan_id}`: Returns scan details and `scan_result_json`.
  - `GET /scans/{scan_id}/events`: Server-Sent Events (SSE) stream emitting `ScanEvent` records in real time until the scan reaches `completed`, `partial`, or `failed`.
- **Findings (`/findings`):**
  - `GET /findings`: Lists findings scoped to the user's targets (filterable by `scan_id`, `status`, and `min_cvss`).
  - `GET /findings/{finding_id}`: Returns a single finding (owner-scoped via `Scan -> Target`).
- **Reports (`/reports`):**
  - `GET /reports/{scan_id}?format=pdf|csv`: Generates and returns a downloadable PDF (`application/pdf`) or CSV (`text/csv`) report containing target info, assessment summary, discovered hosts/services, findings, CVSS severity ratings, evidence, and remediation steps.

### 4. Background Scanner Integration (`app/services/`)
- `app/services/scan_runner.py`: `run_scan_job()` opens an independent SQLModel session, records progress events (`scan_started`, `discovery_running`, `scan_completed` / `scan_partial` / `scan_failed`), executes `run_nmap_assessment()`, and persists `scan_result_json`, `status`, `started_at`, and `finished_at`.
- `app/services/report_generator.py`: `generate_pdf_report()`, `generate_csv_report()`, and `cvss_severity_label()`.

### 5. Docker Setup
- `code/backend/Dockerfile`: `python:3.12-slim` image with `nmap`, `curl`, `code/requirements.txt`, `code/backend/requirements.txt`, and `uvicorn app.main:app --host 0.0.0.0 --port 8000`.
- `code/lab/docker-compose.yml`: Adds the `backend` service on the `breach-lab` network (`127.0.0.1:8000:8000`) with live mounts (`../backend:/app/backend`, `../scanner:/app/scanner:ro`) and least-privilege flags (`cap_drop: ALL`, `no-new-privileges:true`).
- `code/.dockerignore`: Excludes `.venv/`, `frontend/`, `node_modules/`, caches, and `.env` files from Docker build contexts.

---

## Project Layout

```text
code/backend/
├── alembic.ini
├── Dockerfile
├── README.md
├── requirements.txt
├── migrations/
│   ├── env.py
│   └── versions/
└── app/
    ├── __init__.py
    ├── main.py
    ├── database.py
    ├── core/
    │   ├── config.py
    │   ├── deps.py
    │   └── security.py
    ├── models/
    │   ├── user.py
    │   ├── target.py
    │   ├── scan.py
    │   ├── finding.py
    │   └── scan_event.py
    ├── schemas/
    │   ├── auth.py
    │   ├── target.py
    │   ├── scan.py
    │   └── finding.py
    ├── routers/
    │   ├── auth.py
    │   ├── targets.py
    │   ├── scans.py
    │   ├── findings.py
    │   └── reports.py
    └── services/
        ├── scan_runner.py
        └── report_generator.py
```

---

## Setup & Running Locally

1. **Install dependencies** (from `code/`):
   ```powershell
   .\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
   ```

2. **Create `code/backend/.env` from `.env.example`** (from `code/`):
   ```powershell
   Copy-Item backend\.env.example backend\.env
   ```
   Then fill in `DATABASE_URL` and `JWT_SECRET_KEY`:
   ```env
   DATABASE_URL=postgresql+psycopg://USER:PASSWORD@HOST:5432/postgres
   DB_ECHO=false
   JWT_SECRET_KEY=<at-least-32-character-secret>
   JWT_ALGORITHM=HS256
   ACCESS_TOKEN_EXPIRE_MINUTES=60
   CORS_ORIGINS=http://localhost:3000,http://localhost:3001
   ```

3. **Run database migrations** (from `code/backend/`):
   ```powershell
   ..\.venv\Scripts\python.exe -m alembic upgrade head
   ```

4. **Start the API server** (from `code/backend/`):
   ```powershell
   ..\.venv\Scripts\uvicorn.exe app.main:app --reload --port 8000
   ```
   Swagger UI is available at `http://127.0.0.1:8000/docs`.

---

## Running With Docker

From `code/lab/`:
```powershell
docker compose up -d --build
```
This starts `juice-shop` (`127.0.0.1:3000`), `scanner`, and `backend` (`127.0.0.1:8000`) together on the `breach-lab` network so `backend` can scan `http://juice-shop:3000`.

---

## Remaining / Next Integration Notes

- Automated unit/integration tests for `backend/app/` endpoints and services still need to be added under `code/tests/`.
- `Finding` records are currently queried by `GET /findings` and exported by `GET /reports/{scan_id}`; automatic creation of `Finding` rows will be wired in when the CVE/AI verification module is integrated into `run_scan_job`.
- The in-memory JWT revocation store in `app/core/security.py` resets on server restart and works for single-worker deployments; move revoked `jti` entries to PostgreSQL or Redis if running multiple workers later.
