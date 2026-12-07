# Cypherion: Intelligent Cloud Security Management System

> **Secure the Cloud. Predict the Risk. Stop the Threat.**

Cypherion is a full-stack **Cloud Security Posture Management (CSPM)** platform for AWS, built as a final-year B.E. Computer Science & Engineering project. It continuously scans AWS accounts for misconfigurations, scores the contextual risk of every finding, maps how an attacker could chain exposures into a real attack path, and gates every fix behind human approval — so nothing is ever changed in a customer's cloud without explicit consent.

**Student:** Varad Payghan — Roll No. 1115, Class B.E. (CSE) – B
**Institute:** Shreeyash College of Engineering & Technology, Chhatrapati Sambhajinagar
**Project title:** *Cypherion: Intelligent Cloud Security Management System*

---

## What it does

| Capability | What it means in practice |
|---|---|
| **Continuous posture scanning** | 40+ security rules across S3, EC2, IAM, RDS, VPC, CloudTrail, KMS and Lambda, mapped to the CIS AWS Foundations Benchmark v1.5.0 |
| **Contextual risk scoring (0–100)** | A public S3 bucket holding backups scores far higher than the same misconfiguration on an empty test bucket — exposure, data sensitivity, reachability and exploitability are combined, not just severity |
| **Attack-path analysis** | Findings are linked into a graph (rendered with React Flow) showing how an attacker could move from an exposed entry point to a critical asset |
| **Compliance mapping** | CIS, NIST and ISO 27001 control coverage, with per-framework pass/fail views |
| **Approval-gated remediation** | Fixes are proposed as CLI commands and Terraform snippets; an admin must approve before anything executes |
| **Continuous monitoring** | Scheduled scans, change history, notifications and audit logs |
| **MITRE ATT&CK mapping** | Findings are tied to real adversary techniques (e.g. T1078 Valid Accounts, T1530 Data from Cloud Storage) |
| **Reports** | CSV, JSON and PDF exports of findings and compliance posture |
| **Demo Mode** | A fully synthetic AWS environment — clearly labelled, never mixed with live findings — so the platform can be demonstrated without any real AWS account |

## Safety principles

- **Read-only by default.** The live AWS connection uses a cross-account IAM role with read-only permissions (see [`docs/aws-iam-setup-guide.md`](docs/aws-iam-setup-guide.md)). Cypherion cannot write, delete, or read object contents in your AWS account.
- **Demo data is never mixed with live data.** Demo Mode is labelled on every screen and every finding.
- **No automatic remediation.** Every fix requires an explicit human approval.
- **No secrets in the repo.** All credentials come from environment variables (see [`.env.example`](.env.example)).

---

## Tech stack

| Layer | Technology |
|---|---|
| Frontend | React + TypeScript + Vite + Tailwind CSS, React Flow (attack-path graph) |
| Backend | Python 3.12 + FastAPI + Boto3 |
| Database | PostgreSQL 16 + Alembic migrations (SQLite for the Docker-free local path) |
| Queue | Celery + Redis 7 (scan jobs, scheduled scans, report generation) |
| Auth | JWT + role-based access control (admin / analyst / viewer) |
| Deployment | Docker Compose (6 services) or Docker-free local development |
| Testing | pytest (backend), `npm run build` + manual checks (frontend) |

## Architecture

```
                          ┌─────────────────────────────┐
                          │  React + TypeScript SPA     │
                          │  (Vite, Tailwind, React Flow)│
                          └──────────────┬──────────────┘
                                         │ REST / JWT
                                         ▼
┌──────────────┐   ┌──────────────────────────────────────────────┐
│  PostgreSQL  │◄──│  FastAPI backend (Python 3.12 + Boto3)       │
│  (Alembic)   │   │  • Auth + RBAC  • 40+ CIS-mapped rules       │
│              │   │  • Risk engine  • Attack-path graph builder  │
│  Redis       │   │  • Compliance   • Remediation (approval-gated)│
│  (Celery)    │   └──────┬───────────────────────┬───────────────┘
└──────────────┘          │                       │
                          ▼                       ▼
                 ┌────────────────┐      ┌────────────────┐
                 │ Celery worker  │      │ AWS (live mode)│
                 │ + Celery beat  │      │ via STS        │
                 │ (scan jobs)    │      │ AssumeRole     │
                 └────────────────┘      │ (read-only)    │
                                          └────────────────┘
```

```mermaid
flowchart TB
    UI[React Frontend] -->|REST + JWT| API[FastAPI Backend]
    API --> DB[(PostgreSQL)]
    API --> Redis[(Redis)]
    API -->|enqueue scan| Worker[Celery Worker]
    Worker -->|STS AssumeRole, read-only| AWS[AWS Account]
    Worker --> DB
    Beat[Celery Beat] -->|scheduled scans| Worker
    API -->|demo seed| Demo[Synthetic Demo Data]
```

A full component-level description, data-flow diagrams and a scan sequence diagram are in [`docs/system-architecture.md`](docs/system-architecture.md) and [`docs/data-flow-diagrams.md`](docs/data-flow-diagrams.md).

---

## Quick start

### Option A — Docker (recommended)

Prerequisites: Docker + Docker Compose.

```bash
git clone <repo-url> cypherion
cd cypherion
cp .env.example .env
# Edit .env and set SECRET_KEY (generate with: python -c "import secrets; print(secrets.token_urlsafe(32))")
docker compose up --build
```

Then open:

- Frontend: <http://localhost:3000>
- Backend API docs (Swagger): <http://localhost:8000/docs>
- Backend health check: <http://localhost:8000/health>

Stop with `docker compose down`. Add `-v` to also remove the database volume.

### Option B — Docker-free local development

Prerequisites: Python 3.12+, Node.js 20+, PostgreSQL 16 (or SQLite for a zero-setup run).

**Windows:** run [`setup_windows.ps1`](setup_windows.ps1) from PowerShell — it checks Python/Node, creates the backend virtual environment, installs dependencies, runs migrations and starts both servers (see [`docs/installation-guide.md`](docs/installation-guide.md) for the manual steps).

**Linux / macOS:**

```bash
# Backend
cd backend
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp ../.env.example ../.env        # edit DATABASE_URL for SQLite if no Postgres
alembic upgrade head
uvicorn app.main:app --reload --port 8000

# Frontend (new terminal)
cd frontend
npm install
npm run dev                        # http://localhost:5173
```

With no Postgres available, set `DATABASE_URL=sqlite:///./cypherion.db` in `.env` for a local-only run. SQLite is for development only — production and the Docker path use PostgreSQL.

### Demo login

| Field | Value |
|---|---|
| Email | `demo@cypherion.local` |
| Password | `Demo@1234` |

The demo account is seeded with synthetic AWS data (fake accounts, resources and findings). **Demo Mode is labelled on every screen and is never mixed with live findings.**

Seed or reset demo data (requires a logged-in admin/demo user):

```bash
curl -X POST http://localhost:8000/api/v1/demo/seed \
  -H "Authorization: Bearer <token>"
curl -X POST http://localhost:8000/api/v1/demo/reset \
  -H "Authorization: Bearer <token>"
```

Or use the **Demo** controls in the frontend UI. See [`docs/api-documentation.md`](docs/api-documentation.md#demo) and [`docs/demo-and-viva-guide.md`](docs/demo-and-viva-guide.md).

---

## Environment variables

Copy [`.env.example`](.env.example) to `.env` and fill in the values. The full table — including defaults, which services consume each variable, and which are required — is in [`docs/installation-guide.md`](docs/installation-guide.md#environment-variables).

| Variable | Purpose | Example |
|---|---|---|
| `POSTGRES_USER` / `POSTGRES_PASSWORD` / `POSTGRES_DB` | Postgres credentials for Compose | `cypherion` / *(set your own)* / `cypherion` |
| `DATABASE_URL` | SQLAlchemy URL used by the backend | `postgresql+psycopg://cypherion:…@db:5432/cypherion` |
| `REDIS_URL` | Celery broker + result backend | `redis://redis:6379/0` |
| `SECRET_KEY` | JWT signing key — **generate a fresh one, never commit it** | `secrets.token_urlsafe(32)` output |
| `JWT_ALGORITHM` / `ACCESS_TOKEN_EXPIRE_MINUTES` | JWT settings | `HS256` / `60` |
| `CORS_ORIGINS` | Allowed frontend origins | `http://localhost:3000,http://localhost:5173` |
| `VITE_API_URL` | Backend base URL baked into the frontend build | `http://localhost:8000` |
| `CELERY_BROKER_URL` / `CELERY_RESULT_BACKEND` | Celery broker / results (usually same as `REDIS_URL`) | `redis://redis:6379/0` |
| `ENVIRONMENT` / `DEMO_MODE` | `development` / `production`; `true` enables demo seeding | `development` / `false` |

---

## Testing

```bash
# Backend (from backend/)
pytest -v

# Frontend build check (from frontend/)
npm run build

# API smoke test
curl http://localhost:8000/health
```

There is no invented test output in this repo: [`docs/testing-report.md`](docs/testing-report.md) is the template that records the real results after the tests are run, with a clearly marked section to fill in.

## Project structure

```
cypherion/
├── README.md
├── docker-compose.yml
├── .env.example
├── .gitignore
├── setup_windows.ps1
├── docs/
│   ├── abstract.md
│   ├── problem-statement.md
│   ├── objectives.md
│   ├── literature-review.md
│   ├── existing-system-analysis.md
│   ├── proposed-system.md
│   ├── system-architecture.md
│   ├── data-flow-diagrams.md
│   ├── use-case-diagrams.md
│   ├── er-diagram.md
│   ├── database-documentation.md
│   ├── api-documentation.md
│   ├── aws-iam-setup-guide.md
│   ├── installation-guide.md
│   ├── testing-report.md
│   ├── limitations.md
│   ├── future-scope.md
│   └── demo-and-viva-guide.md
├── backend/            # FastAPI app (Python 3.12) — see backend/README if present
│   ├── Dockerfile
│   ├── app/
│   ├── alembic/
│   └── requirements.txt
└── frontend/           # React + TypeScript + Vite app
    ├── Dockerfile
    ├── src/
    └── package.json
```

> **Note:** `backend/` and `frontend/` source code is developed in parallel workstreams. The paths above are the agreed layout; if a path in the docs does not match the code tree yet, the doc says so explicitly rather than inventing a file.

## Screenshots

Screenshots are **to be added after the first successful run** — none are faked here. Planned captures:

1. Dashboard (posture overview + risk distribution)
2. Findings list with risk scores
3. Attack-path graph (React Flow)
4. Compliance view (CIS / NIST / ISO 27001)
5. Remediation approval screen
6. Demo Mode banner (showing the synthetic-data label)

Add them under `docs/screenshots/` and link them from this section once captured.

## Limitations

Honest limits are documented in full in [`docs/limitations.md`](docs/limitations.md). In short: the platform is a student project, not a production CSPM; rule coverage is 40+ checks (not the full CIS Benchmark); risk scoring weights are heuristic, not calibrated against real incident data; remediation execution is approval-gated and limited in scope; and live-mode verification against a real AWS account had not been completed at the time of writing. Anything not yet verified is labelled as such in the docs — nothing here claims a test result that was not run.

## License

Academic project — © 2026 Varad Payghan, Shreeyash College of Engineering & Technology. All rights reserved. This repository is submitted as coursework; reuse for learning is welcome with attribution.
