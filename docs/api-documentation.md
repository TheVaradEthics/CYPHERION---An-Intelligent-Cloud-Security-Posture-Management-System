# API Documentation

Base URL: `http://localhost:8000` (Docker) or `http://localhost:8000` (local backend). Interactive docs: `GET /docs` (Swagger UI) and `GET /redoc`.

## Conventions

- All endpoints are under `/api/v1`, except `GET /health` at the root.
- JSON everywhere; `Content-Type: application/json` on requests with a body.
- Auth: `Authorization: Bearer <access_token>` on every endpoint marked 🔒. Tokens are JWT (HS256), 60-minute default expiry.
- Roles: `admin` > `analyst` > `viewer`. An endpoint lists the minimum role required.
- Pagination: list endpoints accept `?skip=0&limit=50` (default limit 50, max 200).
- Errors: standard shape `{"detail": "<message>"}` with HTTP status (see [Error codes](#error-codes)).

## Health

### `GET /health` — no auth

```http
GET /health
```

Response `200`:

```json
{ "status": "ok", "database": "ok", "redis": "ok", "version": "0.1.0" }
```

If the database or Redis is unreachable the corresponding field is `"error"` and the status is `503`.

---

## Auth

### `POST /api/v1/auth/register` — no auth (first-user / admin-gated in production)

```http
POST /api/v1/auth/register
{ "email": "analyst@example.com", "full_name": "A. Analyst", "password": "Str0ngPass!", "role": "analyst" }
```

Response `201`:

```json
{ "id": "…", "email": "analyst@example.com", "full_name": "A. Analyst", "role": "analyst", "is_active": true, "created_at": "2026-11-12T06:30:00Z" }
```

### `POST /api/v1/auth/login` — no auth

Form-encoded (OAuth2 password flow): `username=<email>&password=<password>`.

Response `200`:

```json
{ "access_token": "eyJ…", "refresh_token": "eyJ…", "token_type": "bearer", "expires_in": 3600 }
```

### `POST /api/v1/auth/refresh` — no auth (refresh token in body)

```http
POST /api/v1/auth/refresh
{ "refresh_token": "eyJ…" }
```

Response `200`: a new `access_token` (same shape as login, without a new refresh token unless rotation is enabled).

### `GET /api/v1/auth/me` — 🔒 any role

Response `200`: the current user object (same shape as register, without the password hash).

---

## AWS accounts

### `POST /api/v1/aws/connect` — 🔒 admin

```http
POST /api/v1/aws/connect
{
  "account_id": "123456789012",
  "name": "production",
  "role_arn": "arn:aws:iam::123456789012:role/CypherionReadOnly",
  "external_id": "a-random-external-id-you-generated",
  "regions": ["ap-south-1", "us-east-1"]
}
```

The backend verifies the role with a test `AssumeRole` + `sts:GetCallerIdentity` before storing anything. Response `201`: the created account (without the ExternalId echoed back in full — only its presence is confirmed).

### `GET /api/v1/aws/accounts` — 🔒 any role

Response `200`: list of accounts (`id`, `account_id`, `name`, `mode`, `status`, `is_active`, `created_at`). `mode` is `live` or `demo`.

### `DELETE /api/v1/aws/accounts/{account_id}` — 🔒 admin

Response `204`. Cascades to regions, resources, scan jobs and schedules for that account (findings are retained for audit history — see [`database-documentation.md`](database-documentation.md)).

### `GET /api/v1/aws/regions` — 🔒 any role

Query: `?account_id=<uuid>`. Response `200`: list of regions with `enabled` flags.

---

## Assets (inventory)

### `GET /api/v1/assets` — 🔒 any role

Query params: `account_id`, `resource_type` (e.g. `s3_bucket`), `region`, `search`, `skip`, `limit`.

Response `200`:

```json
{
  "total": 128,
  "items": [
    {
      "id": "…",
      "resource_type": "s3_bucket",
      "resource_id": "arn:aws:s3:::customer-backups",
      "name": "customer-backups",
      "configuration": { "public_access_block": false, "encryption": "AES256" },
      "tags": { "env": "prod" },
      "last_seen_at": "2026-11-12T06:00:00Z"
    }
  ]
}
```

### `GET /api/v1/assets/{asset_id}` — 🔒 any role

Response `200`: one resource with its full `configuration`, its findings summary, and its latest risk score.

---

## Scans

### `POST /api/v1/scans` — 🔒 analyst+

```http
POST /api/v1/scans
{ "aws_account_id": "…", "regions": ["ap-south-1"] }
```

Response `201`: the created `scan_job` (`id`, `status: "queued"`, `created_at`). The scan runs asynchronously in the Celery worker.

### `GET /api/v1/scans` — 🔒 any role

Query: `account_id`, `status`, `skip`, `limit`. Response `200`: list of scan jobs with `findings_count`.

### `GET /api/v1/scans/{scan_id}` — 🔒 any role

Response `200`: the scan job with timing, status and (when finished) a summary of findings by severity.

### `GET /api/v1/scans/{scan_id}/findings` — 🔒 any role

Query: `severity`, `status`, `skip`, `limit`. Response `200`: the findings produced by that scan (same shape as the findings list below).

---

## Findings

### `GET /api/v1/findings` — 🔒 any role

Query: `account_id`, `severity`, `status`, `service`, `min_risk_score`, `skip`, `limit`.

Response `200`:

```json
{
  "total": 42,
  "items": [
    {
      "id": "…",
      "title": "S3 bucket allows public read access",
      "severity": "critical",
      "status": "open",
      "risk_score": 92,
      "rule_id": "CYP-S3-001",
      "cis_control": "2.1.1",
      "mitre_technique": "T1530",
      "resource": { "resource_type": "s3_bucket", "resource_id": "arn:aws:s3:::customer-backups" },
      "evidence": { "public_access_block": false },
      "created_at": "2026-11-12T06:05:00Z"
    }
  ]
}
```

> `cis_control` is present only where the mapping has been verified against CIS AWS Foundations Benchmark v1.5.0; otherwise the field is `null` and the UI shows "mapping to be verified". `mitre_technique` is likewise limited to verified IDs (T1078, T1580, T1552, T1530, T1526).

### `GET /api/v1/findings/{finding_id}` — 🔒 any role

Response `200`: the full finding, including `evidence`, the latest `risk_assessment` factor breakdown, related `attack_paths`, and any `remediation_actions`.

### `PATCH /api/v1/findings/{finding_id}` — 🔒 analyst+

```http
PATCH /api/v1/findings/{finding_id}
{ "status": "acknowledged" }
```

Allowed transitions: `open` → `acknowledged` / `suppressed`; `acknowledged` → `open` / `resolved` (only after a re-scan confirms the fix) / `suppressed`. Response `200`: the updated finding. Every change is written to `audit_logs`.

---

## Risk

### `GET /api/v1/risk/overview` — 🔒 any role

Query: `account_id`.

Response `200`:

```json
{
  "account_id": "…",
  "posture_score": 68,
  "total_findings": 42,
  "by_severity": { "critical": 3, "high": 11, "medium": 18, "low": 10 },
  "risk_distribution": { "0-25": 10, "26-50": 18, "51-75": 11, "76-100": 3 },
  "top_findings": ["<finding_id>", "…"],
  "trend": [{ "date": "2026-11-11", "posture_score": 64 }]
}
```

`posture_score` is 0–100 (higher = healthier). The formula is documented in [`system-architecture.md`](system-architecture.md).

---

## Attack paths

### `GET /api/v1/attack-paths` — 🔒 any role

Query: `account_id`, `scan_id`, `skip`, `limit`. Response `200`: list of paths (`id`, `title`, `risk_score`, `created_at`).

### `GET /api/v1/attack-paths/{path_id}` — 🔒 any role

Response `200`: the path with its ordered `nodes` — each node has `position`, `node_type` (`entry_point` / `resource` / `identity` / `critical_asset`), `label`, and linked `resource_id` / `finding_id` — ready to render in React Flow.

---

## Compliance

### `GET /api/v1/compliance` — 🔒 any role

Query: `account_id`, `framework` (`CIS` / `NIST` / `ISO 27001`).

Response `200`:

```json
{
  "framework": "CIS",
  "version": "AWS Foundations Benchmark v1.5.0",
  "coverage_percent": 71,
  "controls": [
    { "control_id": "2.1.1", "title": "…", "status": "fail", "findings": 2, "mapping_verified": true },
    { "control_id": "2.1.3", "title": "…", "status": "pass", "findings": 0, "mapping_verified": true }
  ]
}
```

### `GET /api/v1/compliance/frameworks` — 🔒 any role

Response `200`: the frameworks tracked (`name`, `version`, `description`).

### `GET /api/v1/compliance/controls` — 🔒 any role

Query: `framework_id`, `mapping_verified` (optional filter). Response `200`: the control list for a framework, each with `mapping_verified` so the UI can label unverified mappings honestly.

---

## Remediation

### `GET /api/v1/remediation` — 🔒 any role

Query: `finding_id`, `status`, `skip`, `limit`. Response `200`: list of remediation actions.

### `POST /api/v1/remediation/{finding_id}/approve` — 🔒 admin

```http
POST /api/v1/remediation/{finding_id}/approve
```

No request body — the finding in the path identifies the action. Moves the action to `approved`. Response `201`: the updated action. The approval (who, when) is written to `audit_logs`.

### `POST /api/v1/remediation/{finding_id}/execute` — 🔒 admin

Executes the approved action (CLI command and/or Terraform) in the worker, then triggers a re-scan of the affected resource to verify the fix. Response `202`: the action with `status: "executing"`; poll `GET /api/v1/remediation` (or the finding detail) for `completed` / `failed` and the `execution_result`. **Executing without a prior approval returns `409`.**

> There is no single "create remediation" endpoint in the contract: a remediation action is created automatically when a fixable finding is first viewed/proposed (analyst+), via the finding detail flow — see `PATCH /api/v1/findings/{id}` and `GET /api/v1/findings/{id}`. If the implementation adds an explicit create endpoint, document it here and in the Swagger UI before relying on it.

---

## Reports

### `POST /api/v1/reports/generate` — 🔒 analyst+

```http
POST /api/v1/reports/generate
{ "aws_account_id": "…", "format": "pdf", "scope": "findings", "from": "2026-11-01", "to": "2026-11-12" }
```

`format`: `csv` / `json` / `pdf`. `scope`: `findings` / `compliance` / `full`. Response `202`: `{ "report_id": "…", "status": "generating" }` — generation runs in the worker.

### `GET /api/v1/reports` — 🔒 any role

Response `200`: list of generated reports (`id`, `format`, `scope`, `status`, `created_at`, `download_url`).

---

## Monitoring

### `GET /api/v1/monitoring/history` — 🔒 any role

Query: `account_id`, `skip`, `limit`. Response `200`: scan history with posture-score trend points (the data behind the dashboard trend chart).

### `GET /api/v1/monitoring/schedules` — 🔒 admin

Response `200`: list of scan schedules (`id`, `name`, `cron_expression`, `enabled`, `last_run_at`, `next_run_at`).

### `POST /api/v1/monitoring/schedules` — 🔒 admin

```http
POST /api/v1/monitoring/schedules
{ "aws_account_id": "…", "name": "Nightly full scan", "cron_expression": "0 2 * * *", "enabled": true }
```

Response `201`: the created schedule.

### `PATCH /api/v1/monitoring/schedules/{schedule_id}` — 🔒 admin

Update `name`, `cron_expression` or `enabled`. Response `200`.

### `DELETE /api/v1/monitoring/schedules/{schedule_id}` — 🔒 admin

Response `204`.

---

## Notifications

### `GET /api/v1/notifications` — 🔒 any role

Query: `unread_only` (bool), `skip`, `limit`. Response `200`: the current user's notifications, newest first.

### `PATCH /api/v1/notifications/{notification_id}/read` — 🔒 any role

Marks one notification read. Response `200`.

---

## Demo

All demo endpoints require 🔒 admin (or the demo user) **and** `DEMO_MODE=true`; otherwise they return `403`.

### `POST /api/v1/demo/seed` — 🔒 admin

Creates the synthetic demo account, regions, resources, a completed scan, findings, risk scores, attack paths and compliance data. Response `200`: `{ "status": "seeded", "account_id": "…", "findings": 42 }` (counts reflect the seed data actually generated).

### `POST /api/v1/demo/reset` — 🔒 admin

Deletes all demo data (account, findings, paths, schedules) so the demo can be re-seeded cleanly. Response `200`: `{ "status": "reset" }`.

Demo data carries `mode: "demo"` / `source: "synthetic"` throughout and is never returned by live-mode queries; the frontend shows a Demo banner whenever it is displayed.

---

## Error codes

| Status | Meaning | When it occurs |
|---|---|---|
| 400 | Bad Request | Validation error (bad JSON, bad enum, bad cron expression) |
| 401 | Unauthorized | Missing, expired or invalid JWT |
| 403 | Forbidden | Valid token but insufficient role; demo endpoints with `DEMO_MODE=false` |
| 404 | Not Found | Unknown id (finding, scan, account, path, …) |
| 409 | Conflict | Illegal state transition — e.g. executing a remediation that was never approved, or re-approving an already-executed action |
| 422 | Unprocessable Entity | FastAPI request validation failure (field-level detail in the body) |
| 500 | Internal Server Error | Unexpected backend error (details in server logs, never leaked in the body) |
| 503 | Service Unavailable | `/health` dependency (database/Redis) down |

Error body shape (all errors):

```json
{ "detail": "Finding not found" }
```

Validation errors (422) use FastAPI's detail list:

```json
{ "detail": [{ "loc": ["body", "status"], "msg": "…", "type": "…" }] }
```
