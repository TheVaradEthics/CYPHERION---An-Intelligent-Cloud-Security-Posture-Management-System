# Testing Report

> **Status: template — results to be filled in after running the tests.**
> Nothing in this document claims a test result that has not been run. Each section below states what to run, what to record, and the pass criteria. Fill in the "Observed" column with real output, and do not copy numbers from anywhere else in this repo.

## 1. Test environment

| Item | Value (fill in) |
|---|---|
| Date of test run | |
| Tester | |
| Machine / OS | |
| How it was run (Docker / Docker-free) | |
| Backend commit / version | |
| Frontend commit / version | |
| Database (Postgres 16 / SQLite) | |
| `DEMO_MODE` | |
| AWS account used for live tests (or "none — Demo Mode only") | |

## 2. Backend tests (pytest)

**Run:**

```bash
cd backend
pytest -v
```

**Record:**

| Item | Observed (fill in) |
|---|---|
| Command run | |
| Total tests collected | |
| Passed | |
| Failed (list each, with reason) | |
| Skipped (list each, with reason) | |
| Duration | |
| Coverage (if measured: `pytest --cov=app`) | |

**Pass criteria:** all tests pass, or every failure is listed here with a reason and a follow-up. A failure that is not recorded here does not exist as far as this report is concerned.

## 3. Frontend build

**Run:**

```bash
cd frontend
npm run build
```

**Record:**

| Item | Observed (fill in) |
|---|---|
| Build exit code | |
| Build warnings (list) | |
| Output size / chunks (paste the summary) | |
| `npm run lint` result (if configured) | |

**Pass criteria:** build exits 0. Warnings are listed, not hidden.

## 4. API smoke tests

Run against a running backend (`curl http://localhost:8000/health` first).

| # | Check | Expected | Observed (fill in) |
|---|---|---|---|
| 4.1 | `GET /health` | `200`, `status: ok` | |
| 4.2 | `GET /docs` | Swagger UI loads | |
| 4.3 | Login as demo | `200`, JWT returned | |
| 4.4 | `GET /api/v1/auth/me` with token | `200`, demo user | |
| 4.5 | Same endpoint without token | `401` | |
| 4.6 | `POST /api/v1/demo/seed` | `200`, demo data created | |
| 4.7 | `GET /api/v1/findings` | `200`, demo findings listed | |
| 4.8 | `GET /api/v1/risk/overview` | `200`, posture score present | |
| 4.9 | `GET /api/v1/attack-paths` | `200`, paths with nodes | |
| 4.10 | `GET /api/v1/compliance` | `200`, per-framework coverage | |
| 4.11 | Viewer role cannot approve remediation | `403` | |
| 4.12 | Execute remediation without approval | `409` | |

## 5. End-to-end manual checks

| # | Check | Expected | Observed (fill in) |
|---|---|---|---|
| 5.1 | Docker: `docker compose up --build` from a clean checkout | All 6 services healthy | |
| 5.2 | Demo login in the browser | Dashboard loads, Demo banner visible | |
| 5.3 | Create a scan (demo account) | Scan completes; findings appear | |
| 5.4 | Findings sorted by risk score | Highest-risk finding first | |
| 5.5 | Attack-path graph renders | Nodes/edges visible, clickable | |
| 5.6 | Remediation proposal shown for a fixable finding | CLI + Terraform present | |
| 5.7 | Approve as admin, then execute | Status moves to `completed`; re-scan verifies | |
| 5.8 | Report generation (CSV and PDF) | Files download and open | |
| 5.9 | Demo reset, then re-seed | Clean state, then data returns | |
| 5.10 | Live AWS account connect (if available) | Role verified; inventory appears | |

## 6. Defects found

| # | Severity | Description | Reproduction | Status |
|---|---|---|---|---|
| 1 | | | | Open / Fixed |
| 2 | | | | Open / Fixed |

(Add rows as defects are found. A defect with no reproduction steps is not actionable.)

## 7. Results summary (fill in after the run)

- Backend tests: __ passed / __ failed / __ skipped
- Frontend build: pass / fail
- API smoke tests: __ / 12 passed
- Manual checks: __ / 10 passed
- Open defects: __
- Overall verdict: ____________________
- Date and tester signature: ____________________

## 8. What this report does NOT claim

- No test numbers in this file are real until section 7 is filled in from an actual run.
- Live-mode AWS verification is a separate line item (5.10) and must not be assumed from Demo Mode results.
- Performance figures (scan duration, resource counts) must be recorded with the account size they were measured on.
