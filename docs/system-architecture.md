# System Architecture

## 1. Architectural style

Cypherion is a **three-tier web application with asynchronous workers**:

- **Presentation tier** — React + TypeScript single-page application (Vite, Tailwind CSS, React Flow).
- **Application tier** — FastAPI backend (Python 3.12) exposing a REST API, plus Celery workers that run scans and report generation off the request path.
- **Data tier** — PostgreSQL 16 (relational state, via SQLAlchemy + Alembic) and Redis 7 (Celery broker and result backend).

The backend never talks to the browser directly except through the REST API; the frontend never talks to AWS or the database. All AWS access goes through Boto3 in the worker, using STS AssumeRole credentials that live only in memory for the duration of a scan.

## 2. Component diagram

```mermaid
flowchart TB
    subgraph Client
        UI[React SPA<br/>Vite + Tailwind + React Flow]
    end
    subgraph Backend
        API[FastAPI<br/>routers, auth, RBAC]
        Rules[Rule Engine<br/>40+ CIS-mapped rules]
        Risk[Risk Engine<br/>0-100 contextual scoring]
        Graph[Attack-Path Builder<br/>graph from inventory]
        Compl[Compliance Mapper<br/>CIS / NIST / ISO 27001]
        Remed[Remediation Service<br/>CLI + Terraform proposals]
    end
    subgraph Workers
        W[Celery Worker<br/>scan jobs, reports]
        B[Celery Beat<br/>scheduled scans]
    end
    subgraph Data
        PG[(PostgreSQL 16<br/>Alembic migrations)]
        R[(Redis 7<br/>broker + results)]
    end
    subgraph Cloud
        AWS[AWS Account<br/>STS AssumeRole, read-only]
    end
    UI -->|REST + JWT| API
    API --> Rules
    API --> Risk
    API --> Graph
    API --> Compl
    API --> Remed
    API --> PG
    API -->|enqueue| R
    R --> W
    B -->|schedule| R
    W --> Rules
    W --> Risk
    W --> Graph
    W --> PG
    W -->|Boto3 read-only| AWS
```

## 3. Components and responsibilities

| Component | Responsibility |
|---|---|
| Frontend (React SPA) | Dashboards, findings list, attack-path graph (React Flow), compliance views, remediation approval UI, reports, demo-mode banner. Talks only to the REST API. |
| API layer (FastAPI routers) | Request validation, JWT authentication, RBAC checks, response shaping. One router per resource area (auth, accounts, assets, scans, findings, risk, attack-paths, compliance, remediation, reports, monitoring, notifications, demo). |
| Auth + RBAC | JWT access tokens (HS256, 60-minute default expiry) with refresh; roles admin/analyst/viewer enforced per endpoint. |
| Inventory collector | Boto3 calls (read-only `Describe*`/`Get*`/`List*`) per service per region; normalises AWS responses into `cloud_resources` rows. |
| Rule engine | 40+ pure functions: one rule = one check against one resource type, returning a structured finding (rule, severity, evidence, fix). Rules are data-driven where possible so a new rule is a new definition, not a code change. |
| Risk engine | Scores each finding 0–100 from severity plus exposure, data sensitivity, reachability and exploitability (see §5). |
| Attack-path builder | Builds a directed graph from inventory (identities, roles, policies, security groups, buckets, databases) and searches for paths from exposed entry points to critical assets. |
| Compliance mapper | Joins findings to controls in `compliance_controls` and aggregates pass/fail per framework. |
| Remediation service | Renders a CLI command and a Terraform snippet per fixable finding; records approval state; executes only after admin approval; triggers a re-scan to verify. |
| Celery worker | Runs scan jobs and report generation asynchronously; retries transient AWS errors. |
| Celery beat | Fires scheduled scans from `scan_schedules`. |
| PostgreSQL | All persistent state — see [`er-diagram.md`](er-diagram.md) and [`database-documentation.md`](database-documentation.md). |
| Redis | Celery broker + result backend only; no business state. |

## 4. Data flow (summary)

1. User logs in → JWT issued.
2. Admin connects an AWS account (role ARN + ExternalId) → stored in `aws_accounts`.
3. Scan created (manual or scheduled) → Celery task enqueued → worker assumes the role via STS.
4. Worker inventories resources → stores them in `cloud_resources`.
5. Rule engine evaluates resources → findings in `security_findings`, linked to `scan_results`.
6. Risk engine scores findings → `risk_assessments`.
7. Attack-path builder links findings/resources → `attack_paths` + `attack_path_nodes`.
8. Compliance mapper aggregates → framework views.
9. Frontend polls/reads the API → dashboards, graph, reports.
10. Analyst proposes remediation → admin approves → worker executes the fix → re-scan verifies → finding closes.

Full diagrams: [`data-flow-diagrams.md`](data-flow-diagrams.md). The scan sequence is diagrammed in §6 below.

## 5. Risk scoring formula (0–100)

The score is a weighted sum, disclosed here so it can be challenged in a viva (see [`demo-and-viva-guide.md`](demo-and-viva-guide.md)):

```
risk = round(
    severity_base            × 0.40 +
    exposure_score           × 0.25 +
    sensitivity_score        × 0.15 +
    reachability_score       × 0.10 +
    exploitability_score     × 0.10
)
```

| Factor | Scale | What it measures |
|---|---|---|
| `severity_base` | Critical 100, High 75, Medium 50, Low 25 | The rule's static severity |
| `exposure_score` | 0–100 | Public/internet-facing (100) vs. private/internal (0–30) |
| `sensitivity_score` | 0–100 | Data classification of the resource (customer/PII data high; empty test resource low) |
| `reachability_score` | 0–100 | Whether a network/identity path exists from the internet to the resource |
| `exploitability_score` | 0–100 | How easily the weakness is exploited (public exploit, no auth, etc.) |

**Honest caveat:** the weights are heuristic, chosen by judgement, not calibrated against incident data. Two findings with the same rule can score very differently — that is the intended behaviour — but the absolute numbers are a prioritisation aid, not a measured probability of breach. See [`limitations.md`](limitations.md).

## 6. Scan sequence diagram

```mermaid
sequenceDiagram
    participant U as User (analyst/admin)
    participant FE as Frontend
    participant API as FastAPI
    participant Q as Celery + Redis
    participant W as Celery Worker
    participant STS as AWS STS
    participant AWS as AWS APIs
    participant DB as PostgreSQL

    U->>FE: Create scan (account + regions)
    FE->>API: POST /scans
    API->>DB: Insert scan_job (status=queued)
    API->>Q: Enqueue scan task
    API-->>FE: 201 scan_job
    Q->>W: Deliver task
    W->>DB: status=running
    W->>STS: AssumeRole (role ARN + ExternalId)
    STS-->>W: Temporary credentials
    W->>AWS: Describe/List/Get (read-only, per service per region)
    AWS-->>W: Resource data
    W->>DB: Upsert cloud_resources
    W->>W: Run 40+ rules → findings
    W->>W: Score risk (0-100) → risk_assessments
    W->>W: Build attack paths
    W->>DB: Insert findings, scores, paths
    W->>DB: status=completed
    FE->>API: GET /scans/{id}/findings
    API-->>FE: Findings + scores
```

## 7. Deployment architecture

`docker-compose.yml` runs six services on one network (`cypherion-net`): `backend` (8000), `frontend` (nginx, 3000), `db` (Postgres 16, healthchecked), `redis` (healthchecked), `worker` (Celery worker), `beat` (Celery beat). The backend and worker share the backend image; the worker overrides the command to run Celery. Named volumes persist Postgres and Redis data. See [`installation-guide.md`](installation-guide.md) for the Docker and Docker-free topologies.

## 8. Security design

- **JWT + RBAC** on every endpoint; viewer cannot mutate anything.
- **Read-only AWS access**: the IAM policy grants only `Describe*`/`Get*`/`List*` actions plus `ReadOnlyAccess`; no write, no delete, no object-content read, no secret retrieval (see [`aws-iam-setup-guide.md`](aws-iam-setup-guide.md)).
- **ExternalId** on the trust policy prevents the confused-deputy problem.
- **Approval gate**: remediation executes only after an admin approval record exists; approvals are in the audit log.
- **Secrets**: only via environment variables; `.env` is gitignored; no credential is ever stored in the database (only the role ARN and ExternalId, which are identifiers, not secrets).
- **Demo separation**: demo rows carry `mode: "demo"` / `source: "synthetic"` and are filtered on every query; no query mixes demo and live findings.
