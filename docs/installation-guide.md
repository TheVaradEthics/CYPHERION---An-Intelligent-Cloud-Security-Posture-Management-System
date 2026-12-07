# Installation Guide

## 1. Prerequisites

| Requirement | Version | Notes |
|---|---|---|
| Docker + Docker Compose | Docker 24+, Compose v2 | For the Docker path (recommended) |
| Python | 3.12+ | Docker-free path only |
| Node.js | 20 LTS | Docker-free path only |
| PostgreSQL | 16 | Docker-free path only; optional — SQLite works for a local-only run |
| Git | any | To clone the repo |
| AWS account | — | Only for live mode; Demo Mode needs none |

Check versions:

```bash
docker --version && docker compose version
python --version
node --version
```

## 2. Get the code

```bash
git clone <repo-url> cypherion
cd cypherion
```

## 3. Path A — Docker (recommended)

```bash
cp .env.example .env
```

Edit `.env` and set at minimum:

- `POSTGRES_PASSWORD` — a strong password of your own.
- `SECRET_KEY` — generate one: `python -c "import secrets; print(secrets.token_urlsafe(32))"`.
- `DATABASE_URL` — must use the same password as `POSTGRES_PASSWORD` (the example already matches the placeholder; update both together).

Then:

```bash
docker compose up --build
```

What happens: Postgres and Redis start and report healthy; the backend runs `alembic upgrade head` and starts on port 8000; the worker and beat start; the frontend builds and serves on port 3000.

Verify:

- Frontend: <http://localhost:3000>
- API docs: <http://localhost:8000/docs>
- Health: `curl http://localhost:8000/health` → `{"status": "ok", …}`

Useful commands:

```bash
docker compose ps                 # service status
docker compose logs -f backend     # backend logs
docker compose logs -f worker      # scan worker logs
docker compose down                # stop (keeps data)
docker compose down -v             # stop and delete all data
```

### 3.1 Changing ports

Edit the `ports:` mappings in `docker-compose.yml` (e.g. `"8080:8000"` for the backend) and update `VITE_API_URL` in `.env` to match the backend's public port.

## 4. Path B — Docker-free (local development)

### 4.1 Windows (PowerShell)

From the repo root:

```powershell
powershell -ExecutionPolicy Bypass -File .\setup_windows.ps1
```

The script checks Python/Node, creates `backend/.venv`, installs dependencies, creates `.env` from `.env.example` (generating a fresh `SECRET_KEY` and defaulting to SQLite), runs `alembic upgrade head`, installs frontend dependencies, and opens two windows — backend on <http://localhost:8000>, frontend on <http://localhost:5173>. See the script's comments for each step. Demo login: `demo@cypherion.local` / `Demo@1234`.

### 4.2 Linux / macOS (manual)

```bash
# Backend
cd backend
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cd ..

# Environment
cp .env.example .env
# Edit .env: set SECRET_KEY (generate one), and either:
#   DATABASE_URL=sqlite:///./cypherion.db            (zero-setup local run), or
#   DATABASE_URL=postgresql+psycopg://<user>:<pass>@localhost:5432/cypherion
# Also set REDIS_URL / CELERY_* to redis://localhost:6379/0 if you run Redis locally.
# Without Redis, background scans are unavailable — the API still runs, but
# scan creation will fail until a worker is available. For a full local run,
# start Redis (e.g. `docker run -d -p 6379:6379 redis:7`) and a worker:
#   celery -A app.core.celery_app worker --loglevel=info
#   celery -A app.core.celery_app beat --loglevel=info

# Migrations + run
cd backend
alembic upgrade head
uvicorn app.main:app --reload --port 8000

# Frontend (new terminal)
cd frontend
npm install
npm run dev    # http://localhost:5173
```

### 4.3 PostgreSQL setup (Docker-free path, if you want Postgres instead of SQLite)

**Linux (Debian/Ubuntu):**

```bash
sudo apt install postgresql-16
sudo -u postgres psql -c "CREATE USER cypherion WITH PASSWORD 'your-password';"
sudo -u postgres psql -c "CREATE DATABASE cypherion OWNER cypherion;"
```

**Windows:** install PostgreSQL 16 from postgresql.org, create the same user/database in pgAdmin or `psql`, then set `DATABASE_URL=postgresql+psycopg://cypherion:your-password@localhost:5432/cypherion` in `.env`.

**macOS (Homebrew):** `brew install postgresql@16 && brew services start postgresql@16`, then create the user/database as above.

## 5. Environment variables

| Variable | Required | Default | Used by | Notes |
|---|---|---|---|---|
| `POSTGRES_USER` | Yes (Compose) | `cypherion` | db | |
| `POSTGRES_PASSWORD` | Yes (Compose) | — | db, backend | Must match the password in `DATABASE_URL` |
| `POSTGRES_DB` | Yes (Compose) | `cypherion` | db | |
| `DATABASE_URL` | Yes | — | backend, worker, beat | Postgres in Compose; `sqlite:///./cypherion.db` for local-only |
| `REDIS_URL` | Yes | `redis://redis:6379/0` | backend, worker, beat | |
| `SECRET_KEY` | Yes | — | backend, worker, beat | Generate fresh; never commit; rotate by restarting services |
| `JWT_ALGORITHM` | No | `HS256` | backend | |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | No | `60` | backend | |
| `CORS_ORIGINS` | No | `http://localhost:3000,http://localhost:5173` | backend | Comma-separated, no trailing slashes |
| `ENVIRONMENT` | No | `development` | backend | `development` / `production` |
| `DEMO_MODE` | No | `false` | backend | `true` enables demo seed/reset endpoints |
| `CELERY_BROKER_URL` | No | = `REDIS_URL` | worker, beat | |
| `CELERY_RESULT_BACKEND` | No | = `REDIS_URL` | worker, beat | |
| `VITE_API_URL` | No | `http://localhost:8000` | frontend (build-time) | Rebuild the frontend image after changing |

## 6. First run checklist

1. `curl http://localhost:8000/health` returns `status: ok`.
2. Open the frontend; log in as demo (`demo@cypherion.local` / `Demo@1234`) — requires `DEMO_MODE=true` and a seeded demo (see [`demo-and-viva-guide.md`](demo-and-viva-guide.md)).
3. Connect a live AWS account per [`aws-iam-setup-guide.md`](aws-iam-setup-guide.md), or stay in Demo Mode.
4. Run a scan; check the findings list and the attack-path view.
5. Record the results in [`testing-report.md`](testing-report.md).

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| `SECRET_KEY must be set in .env` on `docker compose up` | You did not create `.env`, or `SECRET_KEY` is empty — copy `.env.example` and fill it in |
| Backend exits: `alembic upgrade head` fails | Database unreachable — check `DATABASE_URL` and that the `db` service is healthy (`docker compose ps`) |
| Frontend shows a blank page / API errors | `VITE_API_URL` is wrong, or the backend is not on port 8000 — check `docker compose logs backend` |
| Scan stays `queued` forever | Worker not running (`docker compose ps`); check `docker compose logs worker` and that Redis is healthy |
| `npm ci` fails in the frontend build | No `package-lock.json` in the repo yet — the Dockerfile falls back to `npm install`; commit a lockfile when the frontend workstream adds one |
| Port already in use (3000/8000/5432/6379) | Stop the conflicting service, or change the `ports:` mapping (see §3.1) |
