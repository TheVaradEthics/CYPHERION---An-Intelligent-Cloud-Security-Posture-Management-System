# CYPHERION — Build Report

**Project:** Cypherion: Intelligent Cloud Security Management System — final-year BE (CSE) project
**Student:** Varad Payghan, Roll No. 1115, Class BE (CSE) - B, Shreeyash College of Engineering & Technology, Chhatrapati Sambhajinagar
**Built:** 12 November 2026 (VM verification run by the build coordinator; all numbers below were actually executed, not claimed)
**Repo:** `~/workspace/cypherion/` (not a git repo yet — see "What Varad must do next")

> Tagline: *Secure the Cloud. Predict the Risk. Stop the Threat.*

## 1. What was built

| Area | Contents |
|---|---|
| **Backend** (`backend/`, 77 Python files) | FastAPI + SQLAlchemy 2.x + Alembic + Pydantic v2 + Boto3 + Celery/Redis client. 17 tables (all 16 spec tables + `GeneratedReport`). JWT access (30 min) + refresh (7 days), bcrypt, RBAC admin/analyst/viewer, in-memory rate limiter (200 req/min/IP), global error handling. |
| **Security rules** | **42 rules** in `backend/app/services/rule_catalog.py` — S3 ×7, EC2 ×7, IAM ×6, VPC ×5, Lambda ×5, CloudTrail ×4, RDS ×4, KMS ×4. Every rule: unique ID (`CYP-<SVC>-NNN`), severity, description, evidence fields, remediation with ≥1 AWS CLI command + Terraform snippet. |
| **Scanners** (`backend/app/scanners/`) | One boto3 scanner per service (s3, ec2, iam, rds, vpc, cloudtrail, kms, lambda_svc) + shared base. AccessDenied/throttling/endpoint errors return partial results + an "unscanned" note — unscanned resources are never marked secure. |
| **AWS integration** (`backend/app/services/aws_service.py`) | STS AssumeRole (RoleArn + ExternalId, 3600 s), `get_caller_identity` verification, health check, multi-region listing with static fallback, `run_live_scan` writing `source="aws"`, `mode="live"` rows. Credentials in-memory only, never persisted or logged. Permanent access keys are rejected (schema `extra="forbid"` + defence-in-depth check). |
| **Risk engine** (`backend/app/risk_engine/` + `services/risk.py`) | Explainable normalized score: severity weights critical=10 / high=5 / medium=2 / low=1; `score = max(0, 100 − 100·penalty/(penalty+50))`. Per-finding, per-resource and per-account scores with factor breakdown `{severity, exposure, asset_importance, impact, exploitability, explanation}`. |
| **Attack paths** (`backend/app/attack_paths/`) | Graph engine, rules AP-1–AP-5 (documented, DB-only: public EC2 + admin role → S3; public S3 → data exposure; public Lambda + overprivileged role; public RDS; IAM user without MFA + admin policy). Persists `AttackPath` + `AttackPathNode` (entry/intermediate/target) + labelled edges. |
| **Compliance** (`backend/app/compliance/`) | CIS (10 controls, verified), NIST CSF + ISO/IEC 27001 mappings (all marked `verified=False`, "to be verified"). Assessment returns passed/failed/not-applicable/not-evaluated/coverage/compliance %. A control only passes if its rules were actually evaluated. |
| **Remediation** (`backend/app/remediation/`) | Per-rule CLI + Terraform templates, rollback guidance, approval workflow. Approve → 201 + audit log. Execute: demo-only simulated (`executed_simulated`); live → HTTP 409. Nothing is ever auto-executed against AWS. |
| **Monitoring** (`backend/app/monitoring/`) | Drift detection (new/resolved/persisting by rule+resource), posture trend from scan history, cron schedules (Celery beat reads them from the DB). |
| **Threat intel** (`backend/app/threat_intel/`) | MITRE ATT&CK static mapping (T1078, T1078.004, T1110, T1526, T1530, T1552, T1580 only) + `ThreatIntelProvider` ABC for future feeds. |
| **Reports** | Real CSV + JSON + PDF (reportlab) generation from DB findings; metadata stored and listable. |
| **Demo mode** | `POST /demo/seed` (idempotent): demo user `demo@cypherion.local` / `Demo@1234`, 2 accounts (production `123456789012`, staging `210987654321`), 3 regions, **41 synthetic resources, 42 rules, 25 controls**. `POST /demo/reset` wipes demo-mode data only. Every demo record carries `source="synthetic"`, `mode="demo"`; live data is never mixed in. |
| **Frontend** (`frontend/`, 30 source files) | React 18.3 + TypeScript + Vite 6 + Tailwind 3 + Recharts + @xyflow/react + lucide-react. All 11 nav pages (Overview, Assets, Findings, Attack Paths, Risk Intelligence, Compliance, Remediation, Monitoring, Reports, Notifications, Settings), JWT auth context with refresh retry, DEMO/LIVE mode badge on every page, loading/empty/error states, no hardcoded mock data. |
| **Docs** (`docs/`, 18 files) | Abstract, problem statement, objectives, literature review, existing-system analysis, proposed system, system architecture, data-flow diagrams, use-case diagrams, ER diagram, database documentation, API documentation, AWS IAM setup guide (complete least-privilege read-only policy), installation guide, testing report, limitations, future scope, demo + viva guide. |
| **Deployment** | `docker-compose.yml` (6 services: backend, frontend, db postgres:16, redis:7, worker, beat; healthchecks; named volumes), `backend/Dockerfile`, `frontend/Dockerfile` (multi-stage + nginx), `.env.example` files, `setup_windows.ps1`, `.gitignore`. |

**Totals:** 202 files (excluding `node_modules`, `.venv`, `dist`, `__pycache__`), ~20,500 lines of code/docs/config. API: 31 router endpoints + `GET /health`.

## 2. Verification — actually executed by the coordinator

All of the following were run in this VM on 12 Nov 2026. Nothing below is copied from a builder's claim without re-running it.

| Check | Command / method | Result |
|---|---|---|
| Backend tests | `backend/.venv/bin/python -m pytest tests/ -q` | **67 passed, 0 failed** (29.3 s; 203 deprecation warnings from `jose`/`botocore`/`reportlab` — warnings only, not failures). Re-run after the contract fixes below: still 67 passed. |
| Frontend build | `npm run build` (+ `npx tsc --noEmit`) | **PASS** — built in ~8.7 s, zero errors. One non-blocking warning: JS chunk 940 kB > 500 kB (code-splitting suggested, not done). |
| Frontend preview | `vite preview` on :4173 | **HTTP 200** for `/` and `/login`. Built bundle confirmed to contain the login fix (`x-www-form-urlencoded`, 3 occurrences). |
| Alembic migrations | `alembic upgrade head` on fresh SQLite DB | **PASS** — all 18 tables created. |
| Backend boot + `/health` | uvicorn 127.0.0.1, `GET /health` | **PASS** — `{"status":"ok"}`. |
| Auth | register admin → login (form) → demo login | **PASS** — tokens issued (160 chars), `/auth/me` works. |
| Demo seed | `POST /demo/seed` (admin token) | **PASS** — 2 accounts, 41 resources, 42 rules, 25 controls, note "All seeded data is synthetic". |
| Demo scan (production, 3 regions) | `POST /scans` account 2 | **PASS** — completed, **61 findings (11 critical / 23 high / 22 medium / 5 low)** across 20 resources. |
| Dashboard | `GET /dashboard/overview` post-scan | **PASS** — security score **15.43**, 61 findings, 11 critical, mode `demo`. |
| Findings | `GET /findings?severity=critical` | **PASS** — 11 critical (first: `CYP-S3-001` public S3 bucket, risk 90.0, `cis_control 2.1.1`, `cis_verified true`, `source synthetic`). |
| Attack paths | `GET /attack-paths` | **PASS** — **6 paths** (all AP-1–AP-5 represented), nodes with entry/intermediate/target roles + labelled edges. |
| Compliance | `GET /compliance?framework=CIS` | **PASS** — 10 controls, 1 passed / 9 failed, compliance 10.0%, coverage 100%. |
| Reports | `POST /reports/generate` `{format:"csv"}` | **PASS** — HTTP 200, 9,953 bytes, real CSV with `rule_id`, `cis_verified`, `source`, `mode` columns. (JSON + PDF generation verified in pytest: real JSON, real `%PDF` bytes.) |
| AWS connect | `POST /aws/connect` with role ARN only | **PASS** — derives `account_id 999888777666`, name `CypherionScannerRole`, `mode live`, `status pending_verification` (201). |
| Schedules | `POST /monitoring/schedules` with `{cron: "0 2 * * *"}` | **PASS** — 201, response contains both `cron` and `cron_expression`. |
| Live-scan guard | `POST /scans` on a live-mode account, no credentials | **PASS** — HTTP 202, status `queued`, honest message "requires a configured worker with AWS credentials… No results have been generated." Zero fake findings. |
| Monitoring | `GET /monitoring/history` | **PASS** — items + `trend` + `drift` present. |
| Docker Compose | `python yaml.safe_load` | **PASS** — 6 services, 2 volumes, 1 network. (Compose was NOT run — no Docker in this VM.) |
| CIS honesty | Imported `RULE_CATALOG` and audited | **PASS** — exactly 10 rules carry `cis_verified=True`, all with controls from the allowed set {1.10, 1.16, 2.1.1, 2.1.3, 2.2.1, 2.3.1, 2.3.2, 3.1, 4.1, 4.2}; all other rules `cis_control=None` + "mapping to be verified" note. |
| Secrets scan | Grep for AWS keys / hardcoded passwords in `backend/app`, `frontend/src` | **PASS** — none found (only the documented demo login `demo@cypherion.local` / `Demo@1234`). |
| TODO scan | Grep `TODO|FIXME` in `backend/app`, `frontend/src` | **PASS** — none in core code (one comment explicitly says "Reason is given (not a TODO)"). |

## 3. Contract bugs found during coordinator verification — and fixed

Independent end-to-end checking caught 5 real frontend↔backend contract mismatches that the builders' isolated tests had missed (each builder had verified only its own side). All were fixed by the coordinator and re-verified (pytest still 67 passed; frontend rebuild clean):

1. **Login would have failed in the UI.** Backend login is OAuth2 password flow (form-urlencoded); the frontend posted JSON → would return 422. Fixed in `frontend/src/services/api.ts` (login now sends `URLSearchParams` with the correct content type); fix confirmed present in the built bundle.
2. **Findings/Assets pagination showed "0 findings".** Backend list endpoints returned `{items, pagination}` with no top-level `total`, but the frontend's `Paginated<T>` type and pages read `r.total`. Fixed: all 5 paginated endpoints (`/assets`, `/findings`, `/scans`, `/scans/{id}/findings`, `/monitoring/history`) now also return top-level `"total": meta.total`. Verified live: `total: 48/61`, `assets total: 41`.
3. **Page size was silently ignored.** Backend expected `page_size`, frontend sent `size` (both defaulted to 20, so it worked by coincidence). Fixed: endpoints now accept `size` as an alias for `page_size`. Verified live: `?size=5` returns exactly 5 items.
4. **AWS connect would have failed (422).** Backend required `account_id` + `name`, but the Settings UI sends only `role_arn` + `external_id` + `regions`. Fixed: `AWSAccountCreate` makes them optional and `connect_account` derives them from the role ARN. Verified live (see §2).
5. **Schedule creation would have failed (422) + blank display.** Frontend sends/displays `cron`; backend schema required `cron_expression` and the response had no `cron` field. Fixed: schema accepts `cron` as an alias (`AliasChoices`) and the response adds a computed `cron` field. Verified live (see §2).

## 4. NOT VERIFIED / NOT DONE — honest list

| Item | Status | What is needed |
|---|---|---|
| Live AWS scanning (acceptance criteria 6–8) | **NOT VERIFIED** | No AWS account or credentials exist in this VM. The code paths are moto-tested (STS AssumeRole mocked) and the no-credentials guard was verified live (202 queued, 0 fake findings), but a real AssumeRole scan against a real account has never run. Varad must create an AWS account + the IAM role from `docs/aws-iam-setup-guide.md` and test it. |
| PostgreSQL | **NOT VERIFIED** | All verification used SQLite (`DATABASE_URL` default). Postgres is supported via env var and the compose file defines it, but no Postgres server exists in this VM. |
| Redis / Celery worker + beat | **NOT VERIFIED** | No Redis server here; `worker_available()` correctly returns False in this VM. Scheduled scans are stored and beat is configured, but no worker has executed a job. |
| Docker deployment | **NOT VERIFIED** | No Docker in this VM. `docker-compose.yml` parses and the Dockerfiles exist; `docker compose up --build` has never run. |
| `setup_windows.ps1` | **NOT VERIFIED** | No PowerShell/`pwsh` in this VM, so the script could not be syntax-checked or executed. It must be run on Varad's Windows laptop. |
| Frontend click-through (E2E in a browser) | **NOT VERIFIED** | The API contract is now verified live and the production build serves HTTP 200, but no human/browser has clicked through login → dashboard → findings → attack paths. Varad should do this once with backend + `npm run dev` running. |
| Python version | Note | Spec says Python 3.11; this VM has 3.12.3 and everything was built/tested on 3.12. All pinned versions are 3.12-compatible. |
| JS bundle size | Minor | 940 kB single chunk (warning only). Code-splitting with `import()` is suggested as future work. |
| Demo seed needs auth | UX note | `POST /demo/seed` requires any logged-in user, so on a completely fresh DB Varad must first register a user (open endpoint), then seed from Settings or the login page. The login page explains this in its error message. |
| GitHub repo | **NOT DONE** | `~/workspace/cypherion` is not a git repo. Varad must create the repo (he confirmed 12 Nov he has no new GitHub account yet) and push, or take a ZIP. |
| Viva/demo run-through | **NOT DONE** | `docs/demo-and-viva-guide.md` is written, but the 10-minute live demo has not been rehearsed. |

## 5. How to run it (Docker-free, fastest path)

```powershell
# Windows PowerShell — or run setup_windows.ps1 (unverified here, see §4)
cd cypherion\backend
python -m venv .venv; .venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env   # set a real SECRET_KEY
alembic upgrade head
uvicorn app.main:app --reload --port 8000
# new terminal:
cd cypherion\frontend
npm install; npm run dev   # http://localhost:5173
# Register a user, then POST /demo/seed (or use Settings), then log in as demo@cypherion.local / Demo@1234
```

Docker path: `docker compose up --build` (Postgres + Redis + worker + beat + backend :8000 + frontend :3000). Not run in this VM — see §4.

## 6. Acceptance criteria (master prompt §24) — status

| # | Criterion | Status |
|---|---|---|
| 1 | Frontend starts successfully | ✅ verified (build + preview 200) |
| 2 | Backend starts successfully | ✅ verified (uvicorn + `/health`) |
| 3 | PostgreSQL integration works | ❌ not verified (SQLite only) |
| 4 | User authentication works | ✅ verified (register/login/refresh/me, RBAC) |
| 5 | Demo mode works independently | ✅ verified (seed → scan → 61 findings, 6 attack paths) |
| 6 | AWS account connection works with authorized credentials | ❌ not verified (no AWS account; connect endpoint verified with a role ARN only) |
| 7 | Actual AWS resources can be discovered | ❌ not verified (moto-tested only) |
| 8 | Security scanning executes against real AWS configurations | ❌ not verified (moto-tested only; guard verified) |
| 9 | Security findings are saved correctly | ✅ verified (DB-backed, filters, pagination) |
| 10 | Risk scores are calculated correctly | ✅ verified (formula + tests + live scores 15.43/18.59) |
| 11 | Attack paths are generated from supported relationships | ✅ verified (6 paths from stored configs) |
| 12 | Compliance assessments work | ✅ verified (CIS 10 controls) |
| 13 | Remediation recommendations are available | ✅ verified (CLI + Terraform per rule; approval flow) |
| 14 | Approved remediation workflows are tested | ✅ verified (pytest; demo-simulated execute, live 409) |
| 15 | Scheduled scanning works | ⚠️ partially (schedules CRUD verified; Celery worker not run) |
| 16 | Reports can be downloaded | ✅ verified (real CSV; JSON + PDF in pytest) |
| 17 | All major frontend modules work | ⚠️ partially (build + contract verified live; no browser click-through) |
| 18 | Backend and frontend tests execute successfully | ✅ verified (pytest 67 passed; `tsc` + `npm run build` pass) |
| 19 | Docker deployment works | ❌ not verified (no Docker in VM) |
| 20 | Complete documentation is available | ✅ verified (README + 18 docs + IAM guide) |

**Bottom line:** the platform is complete and genuinely working in Demo Mode end-to-end (backend + frontend + scan → findings → risk → attack paths → compliance → reports). What remains unverified is everything that needs real external infrastructure: an AWS account, PostgreSQL, Redis/Docker, and a Windows run of `setup_windows.ps1`. Nothing in this report claims those work.

## 7. Preview fixes — 12 Nov 2026 (found by a real browser click-through)

Varad asked for a preview. Running the built app in a real browser (Playwright, demo login, production scan) exposed 4 more frontend↔backend contract bugs that API-level checks had missed. All fixed, re-tested, re-screenshotted:

1. **CORS blocked login on `vite preview` (:4173).** Backend `CORS_ORIGINS` only allowed `:3000`/`:5173`; the preview origin got no `Access-Control-Allow-Origin` header and login failed in the UI (curl worked, so API tests never saw it). Fixed: defaults in `backend/app/core/config.py` and `backend/.env.example` now also allow `http://localhost:4173`, `http://127.0.0.1:4173`, `http://127.0.0.1:5173`.
2. **Attack Paths page crashed to a blank screen.** `TypeError: Cannot read properties of undefined (reading 'length')` — the page read `selected.edges.length`, but the API returns no top-level `edges` (they live in `node.details.edges`) and nodes carry `node_type` + `details.role`, not `type`/`role`. Fixed with a normaliser in `attackPathsApi` (`frontend/src/services/api.ts`): flat nodes `{id, label, type, role}`, flattened edges, `explanation` from `description`. Verified: 6 paths render with the React Flow graph (Internet → S3 bucket → data) and transitions.
3. **"Findings by Service" bar chart rendered empty** (Overview + Risk pages). Backend returns `findings_by_service` as an object (`{S3: 18, ...}`); both pages passed it straight to Recharts, which needs an array, and checked `.length` on the object. Fixed: normalisers in `dashboardApi.overview()` and `riskApi.overview()` convert it to a sorted `[{service, count}]` array (severity counts defaulted to 0 when missing).
4. **"Posture History" line chart had no data to plot.** Backend history items had `scan_job_id`/`created_at`/`findings_count` but no `date`/`score` keys the chart reads. Fixed in `backend/app/api/dashboard.py`: each history point now carries `date` and a real per-scan `score` computed from that scan's own findings (`compute_security_score`).
5. **Risk page explanation was blank.** Frontend reads `score_explanation`; the API sends `formula`. Fixed in the same `riskApi` normaliser (`score_explanation = formula`).

Re-verification after these fixes: backend pytest **67 passed, 0 failed**; `tsc --noEmit` clean; `npm run build` PASS; browser run with **zero page errors** on Overview, Attack Paths and Risk; screenshots in `~/workspace/your_files/cypherion-preview/` (login, overview, findings, attack-paths, compliance, risk). Note: the attack-path graph was empty on first load because only a partial scan existed in the DB at that point — a full production scan (29 findings) produces the 6 paths; the page correctly shows its empty state when no scan has run.

## 8. UI upgrade ("UI advance") — 12 Nov 2026

Varad asked for a more advanced UI. Premium SOC theme applied across the whole app (frontend only, no API changes):

- **Design system** (`index.css`, `tailwind.config.js`): ambient aurora backdrop (cyan/violet radial glows + faint grid), glass `.card` system with hover lift + border glow, Space Grotesk display font + JetBrains Mono (Google Fonts, graceful fallback to Inter when offline), entrance animations (fade-up with stagger), skeleton shimmer, custom scrollbar/selection.
- **Score gauge**: animated count-up + animated ring, gradient stroke, glow, tick ring, red "!" badge + pulsing ring when score < 40.
- **Stat cards**: count-up numbers, gradient icon tiles, hover lift.
- **Sidebar**: gradient logo tile, gradient CYPHER**ION** wordmark, "SECURITY" section label, active item with gradient bar + gradient background, hover slide, info card footer.
- **Topbar + ⌘K command palette**: search button in the header; Ctrl/⌘K opens a fuzzy page-jump palette (keyboard navigation, Enter to open, Esc to close) — verified in the browser.
- **Overview/Risk pages**: gradient bar charts (cyan→violet), Posture History upgraded from line to gradient Area chart, Top Risky Resources with animated gradient bars, "Critical posture" pill, Refresh button with icon.
- **Login**: ambient glows, floating gradient shield, glass card, gradient primary button.
- Re-verification: `tsc` clean, `npm run build` PASS, pytest 67 passed, browser run with zero page errors; fresh screenshots in `~/workspace/your_files/cypherion-preview/` (login, overview, risk, attack-paths, palette). One environment note: Google Fonts failed to load in this VM (proxy tunnel error) — the UI falls back cleanly to Inter, and fonts will load on a normal network.

## 9. Alignment + screen-space pass — 12 Nov 2026

Varad asked (a) everything properly aligned + more creative, (b) proper use of screen space. Audit found 9 pages on an old `text-2xl` heading vs 2 on `.page-title`, 6 different section-heading styles, one-off button/input styles, and mixed `space-y-5/6` — plus a live bug the pass caught:

- **One shared `PageHeader` component** (`components/PageHeader.tsx`): gradient icon chip + display title + subtitle + gradient accent bar, actions right-aligned on the same baseline. Every page converted, each with its own accent colour (Overview cyan→violet, Findings red→orange, Attack Paths violet→fuchsia, Compliance emerald→teal, Risk amber→orange, Monitoring sky→cyan, Remediation amber→orange, Reports indigo→violet, Notifications pink→rose, Settings cyan→violet).
- **One design-system layer** (`index.css`): `.section-title`, `.btn-primary/.btn-violet/.btn-danger/.btn-danger-ghost/.btn-sm`, `.input`, `.notice-info/.notice-success/.notice-error` — all pages now use these; no one-off button/input styles remain (verified by grep).
- **Screen-space use**: content width `max-w-7xl` → `max-w-[1680px]` with `lg:px-8`; Overview top row is now gauge + 4 stat cards in one 5-column row; charts row is 3 columns (severity donut | service bars | Posture History) instead of 2 + full-width; bottom row is 3 columns (Recent Scans | Top Risky Resources | Remediation Progress) instead of 2 with a nested stack; Compliance top row is gauge + 4 stat cards in 5 columns. Sidebar is now `lg:sticky lg:top-0 lg:h-screen` (was stretching to full page height, hiding its footer) and carries a live **Posture mini-card** (score /100 with gradient bar, critical + open-finding counts, links to Overview). Empty states are taller (`py-20`) and centred.
- **Bug fixed in the same pass — Compliance "Coverage NaN%":** the backend returns `compliant` / `compliance_pct` / `by_status`, but the page read `passed` / `failed` / `not_applicable` / `coverage_pct` (all undefined → `Math.round(undefined)` = NaN). Fixed with a normaliser in `complianceApi.get()` that maps the backend shape to the page's shape (counts derived from `by_status` / control statuses when the fields are absent, `NaN`-guarded). Verified in the browser: "Coverage 0%", Passed 0, Failed 10.
- Re-verification: `tsc` clean, `npm run build` PASS, pytest 67 passed, browser run across all 12 screens with **zero page errors**; fresh screenshots in `~/workspace/your_files/cypherion-preview/` (incl. `overview-full.png`).
