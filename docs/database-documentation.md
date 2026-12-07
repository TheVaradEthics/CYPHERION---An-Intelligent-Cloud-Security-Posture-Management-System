# Database Documentation

PostgreSQL 16 in Docker/production; SQLite for Docker-free local development only. Migrations are managed with Alembic (`backend/alembic/`). All timestamps are UTC. `id` is an **Integer autoincrement primary key** on every table (this matches the implemented models in `backend/app/models/models.py`). `created_at` / `updated_at` exist on all mutable tables (via a `TimestampMixin`). Foreign keys are Integers referencing the parent table's `id`.

Conventions: `status` columns use short string enums (listed per table); soft-delete is **not** used — deletes are hard deletes except where the notes say history is retained; foreign keys use `ON DELETE CASCADE` for owned children and `ON DELETE SET NULL` for audit references so history survives a user/account deletion.

## 1. users

People who log in to Cypherion.

| Column | Type | Constraints | Notes |
|---|---|---|---|
| id | INTEGER | PK, autoincrement | |
| email | VARCHAR(255) | UNIQUE, NOT NULL | Login identifier |
| hashed_password | VARCHAR(255) | NOT NULL | bcrypt hash; never returned by the API |
| full_name | VARCHAR(255) | NULL | Display name |
| role | VARCHAR(20) | NOT NULL, default `viewer` | `admin` / `analyst` / `viewer` |
| is_active | BOOLEAN | NOT NULL, default true | Deactivated users cannot log in |
| created_at / updated_at | TIMESTAMPTZ | NOT NULL | |

Indexes: `email` (unique). The demo user is `demo@cypherion.local` (role `admin` in Demo Mode only).

## 2. aws_accounts

Connected AWS accounts.

| Column | Type | Constraints | Notes |
|---|---|---|---|
| id | INTEGER | PK, autoincrement | |
| account_id | VARCHAR(20) | UNIQUE, NOT NULL | AWS 12-digit account ID |
| name | VARCHAR(255) | NOT NULL | Human label, e.g. `production` |
| role_arn | VARCHAR(512) | NULL | Cross-account role ARN, e.g. `arn:aws:iam::123456789012:role/CypherionReadOnly`; NULL for the demo account |
| external_id | VARCHAR(255) | NULL | ExternalId for the trust policy (confused-deputy protection) |
| mode | VARCHAR(10) | NOT NULL, default `live` | `live` or `demo` — **this is the demo/live separator**; every query filters on it |
| source | VARCHAR(20) | NOT NULL, default `aws` | `aws` or `synthetic` (synthetic = demo seed data) |
| status | VARCHAR(30) | NOT NULL, default `pending_verification` | Verification state of the account connection |
| is_active | BOOLEAN | NOT NULL, default true | Inactive accounts are not scanned |
| created_at / updated_at | TIMESTAMPTZ | NOT NULL | |

Indexes: `account_id` (unique); index on `mode`.

## 3. aws_regions

Regions enabled for scanning, per account.

| Column | Type | Constraints | Notes |
|---|---|---|---|
| id | INTEGER | PK | |
| aws_account_id | INTEGER | FK → aws_accounts.id, CASCADE, NOT NULL | |
| region | VARCHAR(32) | NOT NULL | e.g. `ap-south-1`, `us-east-1` |
| enabled | BOOLEAN | NOT NULL, default true | |
| created_at | TIMESTAMPTZ | NOT NULL | |

Indexes: UNIQUE (`aws_account_id`, `region`).

## 4. cloud_resources

One row per inventoried AWS resource.

| Column | Type | Constraints | Notes |
|---|---|---|---|
| id | INTEGER | PK | |
| aws_account_id | INTEGER | FK → aws_accounts.id, CASCADE, NOT NULL | |
| aws_region_id | INTEGER | FK → aws_regions.id, SET NULL | |
| resource_type | VARCHAR(64) | NOT NULL | `s3_bucket`, `ec2_instance`, `iam_user`, `iam_role`, `rds_instance`, `vpc`, `cloudtrail`, `kms_key`, `lambda_function`, … |
| resource_id | VARCHAR(512) | NOT NULL | AWS identifier (ARN or name) |
| name | VARCHAR(512) | NULL | Human-readable name / tag Name |
| configuration | JSONB | NOT NULL, default `{}` | Normalised configuration snapshot used by the rule engine |
| tags | JSONB | NOT NULL, default `{}` | AWS tags as key/value |
| last_seen_at | TIMESTAMPTZ | NOT NULL | Updated on every inventory; resources not seen in the latest scan are stale |
| created_at / updated_at | TIMESTAMPTZ | NOT NULL | |

Indexes: UNIQUE (`aws_account_id`, `resource_type`, `resource_id`); index on (`aws_account_id`, `resource_type`); GIN index on `configuration` for rule queries.

## 5. security_rules

Rule definitions (the 40+ checks).

| Column | Type | Constraints | Notes |
|---|---|---|---|
| id | INTEGER | PK | |
| rule_id | VARCHAR(64) | UNIQUE, NOT NULL | Stable code, e.g. `CYP-S3-001` |
| title | VARCHAR(255) | NOT NULL | |
| description | TEXT | NOT NULL | |
| service | VARCHAR(64) | NOT NULL | `s3`, `ec2`, `iam`, `rds`, `vpc`, `cloudtrail`, `kms`, `lambda` |
| severity | VARCHAR(20) | NOT NULL | `critical` / `high` / `medium` / `low` |
| cis_control | VARCHAR(32) | NULL | e.g. `2.1.1`; NULL where the mapping is still to be verified against CIS AWS Foundations Benchmark v1.5.0 |
| mitre_technique | VARCHAR(16) | NULL | e.g. `T1530`; only verified IDs (see [`literature-review.md`](literature-review.md)) |
| remediation_cli | TEXT | NULL | Template CLI command for the fix |
| remediation_terraform | TEXT | NULL | Template Terraform snippet for the fix |
| is_active | BOOLEAN | NOT NULL, default true | |
| created_at / updated_at | TIMESTAMPTZ | NOT NULL | |

Indexes: `rule_id` (unique); index on `service`.

## 6. scan_jobs

One row per scan run.

| Column | Type | Constraints | Notes |
|---|---|---|---|
| id | INTEGER | PK | |
| aws_account_id | INTEGER | FK → aws_accounts.id, CASCADE, NOT NULL | |
| triggered_by | INTEGER | FK → users.id, SET NULL | NULL for scheduled scans |
| status | VARCHAR(20) | NOT NULL, default `queued` | `queued` / `running` / `completed` / `failed` |
| started_at / finished_at | TIMESTAMPTZ | NULL | |
| findings_count | INTEGER | NOT NULL, default 0 | Denormalised count for list views |
| error_message | TEXT | NULL | Populated when `status = failed` |
| celery_task_id | VARCHAR(255) | NULL | For tracing the worker task |
| created_at | TIMESTAMPTZ | NOT NULL | |

Indexes: index on (`aws_account_id`, `created_at` DESC).

## 7. scan_results

Per-rule outcome within a scan (including passes — this is what compliance percentages are computed from).

| Column | Type | Constraints | Notes |
|---|---|---|---|
| id | INTEGER | PK | |
| scan_job_id | INTEGER | FK → scan_jobs.id, CASCADE, NOT NULL | |
| rule_id | INTEGER | FK → security_rules.id, CASCADE, NOT NULL | |
| resource_id | INTEGER | FK → cloud_resources.id, SET NULL | NULL for account-level rules |
| status | VARCHAR(20) | NOT NULL | `pass` / `fail` / `error` / `skipped` |
| created_at | TIMESTAMPTZ | NOT NULL | |

Indexes: UNIQUE (`scan_job_id`, `rule_id`, `resource_id`); index on (`scan_job_id`, `status`).

## 8. security_findings

The core fact table — one row per violation.

| Column | Type | Constraints | Notes |
|---|---|---|---|
| id | INTEGER | PK | |
| scan_job_id | INTEGER | FK → scan_jobs.id, CASCADE, NOT NULL | |
| rule_id | INTEGER | FK → security_rules.id, CASCADE, NOT NULL | |
| resource_id | INTEGER | FK → cloud_resources.id, SET NULL | |
| aws_account_id | INTEGER | FK → aws_accounts.id, CASCADE, NOT NULL | Denormalised for fast filtering; also carries the demo flag via the account |
| title | VARCHAR(255) | NOT NULL | Copied from the rule at scan time |
| description | TEXT | NOT NULL | Finding-specific detail |
| severity | VARCHAR(20) | NOT NULL | `critical` / `high` / `medium` / `low` |
| status | VARCHAR(20) | NOT NULL, default `open` | `open` / `acknowledged` / `resolved` / `suppressed` |
| evidence | JSONB | NOT NULL, default `{}` | The configuration values that triggered the rule |
| created_at / updated_at | TIMESTAMPTZ | NOT NULL | |

Indexes: index on (`aws_account_id`, `status`); index on (`severity`, `created_at` DESC); index on (`scan_job_id`).

## 9. risk_assessments

0–100 score per finding, with the factor breakdown.

| Column | Type | Constraints | Notes |
|---|---|---|---|
| id | INTEGER | PK | |
| finding_id | INTEGER | FK → security_findings.id, CASCADE, NOT NULL | |
| score | INTEGER | NOT NULL | 0–100 (see formula in [`system-architecture.md`](system-architecture.md)) |
| severity_base | INTEGER | NOT NULL | 25/50/75/100 |
| exposure_score | INTEGER | NOT NULL | 0–100 |
| sensitivity_score | INTEGER | NOT NULL | 0–100 |
| reachability_score | INTEGER | NOT NULL | 0–100 |
| exploitability_score | INTEGER | NOT NULL | 0–100 |
| computed_at | TIMESTAMPTZ | NOT NULL | |

Indexes: UNIQUE (`finding_id`, `computed_at`) — re-scores create new rows; the latest row is current.

## 10. attack_paths

One row per discovered attack path.

| Column | Type | Constraints | Notes |
|---|---|---|---|
| id | INTEGER | PK | |
| aws_account_id | INTEGER | FK → aws_accounts.id, CASCADE, NOT NULL | |
| scan_job_id | INTEGER | FK → scan_jobs.id, CASCADE, NOT NULL | The scan the path was derived from |
| title | VARCHAR(255) | NOT NULL | e.g. `Public S3 bucket → IAM role → RDS database` |
| risk_score | INTEGER | NOT NULL | Highest finding score on the path (0–100) |
| created_at | TIMESTAMPTZ | NOT NULL | |

Indexes: index on (`aws_account_id`, `risk_score` DESC).

## 11. attack_path_nodes

Ordered nodes of a path.

| Column | Type | Constraints | Notes |
|---|---|---|---|
| id | INTEGER | PK | |
| attack_path_id | INTEGER | FK → attack_paths.id, CASCADE, NOT NULL | |
| position | INTEGER | NOT NULL | 0-based order along the path |
| resource_id | INTEGER | FK → cloud_resources.id, SET NULL | |
| finding_id | INTEGER | FK → security_findings.id, SET NULL | The finding that enables this step, if any |
| node_type | VARCHAR(64) | NOT NULL | `entry_point`, `resource`, `identity`, `critical_asset` |
| label | VARCHAR(255) | NOT NULL | Display label for the graph |
| created_at | TIMESTAMPTZ | NOT NULL | |

Indexes: UNIQUE (`attack_path_id`, `position`).

## 12. compliance_frameworks

Frameworks tracked (CIS, NIST, ISO 27001).

| Column | Type | Constraints | Notes |
|---|---|---|---|
| id | INTEGER | PK | |
| name | VARCHAR(64) | UNIQUE, NOT NULL | `CIS`, `NIST`, `ISO 27001` |
| version | VARCHAR(64) | NULL | e.g. `AWS Foundations Benchmark v1.5.0` |
| description | TEXT | NULL | |

## 13. compliance_controls

Individual controls within a framework.

| Column | Type | Constraints | Notes |
|---|---|---|---|
| id | INTEGER | PK | |
| framework_id | INTEGER | FK → compliance_frameworks.id, CASCADE, NOT NULL | |
| control_id | VARCHAR(64) | NOT NULL | e.g. `2.1.1` (CIS), or the NIST/ISO control reference |
| title | VARCHAR(255) | NOT NULL | |
| description | TEXT | NULL | |
| mapping_verified | BOOLEAN | NOT NULL, default false | True only where the mapping was verified against the framework text; otherwise the control is shown as "mapping to be verified" |

Indexes: UNIQUE (`framework_id`, `control_id`).

**Mapping table:** rules ↔ controls is a many-to-many join (implemented as a join table `rule_compliance_controls` with `rule_id` + `control_id`, both FKs, composite PK). It is not counted in the 16-table list above because it carries no attributes of its own.

## 14. remediation_actions

Proposed, approved and executed fixes.

| Column | Type | Constraints | Notes |
|---|---|---|---|
| id | INTEGER | PK | |
| finding_id | INTEGER | FK → security_findings.id, CASCADE, NOT NULL | |
| proposed_by | INTEGER | FK → users.id, SET NULL | |
| approved_by | INTEGER | FK → users.id, SET NULL | NULL until approved |
| status | VARCHAR(20) | NOT NULL, default `pending_approval` | `pending_approval` / `approved` / `rejected` / `executing` / `completed` / `failed` |
| cli_command | TEXT | NOT NULL | The exact command that will run |
| terraform_snippet | TEXT | NULL | Equivalent Terraform |
| execution_result | JSONB | NULL | stdout/stderr/exit code after execution |
| approved_at / executed_at | TIMESTAMPTZ | NULL | |
| created_at / updated_at | TIMESTAMPTZ | NOT NULL | |

Indexes: index on (`finding_id`, `status`); index on (`status`, `created_at` DESC).

## 15. audit_logs

Append-only record of who did what. Rows are never updated; only inserted.

| Column | Type | Constraints | Notes |
|---|---|---|---|
| id | INTEGER | PK | |
| user_id | INTEGER | FK → users.id, SET NULL | NULL for system/scheduler actions |
| action | VARCHAR(128) | NOT NULL | e.g. `login`, `account.connect`, `scan.create`, `remediation.approve`, `remediation.execute`, `demo.reset` |
| target_type | VARCHAR(64) | NULL | `finding`, `account`, `scan`, `remediation`, … |
| target_id | INTEGER | NULL | |
| details | JSONB | NOT NULL, default `{}` | |
| created_at | TIMESTAMPTZ | NOT NULL | |

Indexes: index on (`user_id`, `created_at` DESC); index on (`action`, `created_at` DESC).

## 16. notifications

User-facing alerts.

| Column | Type | Constraints | Notes |
|---|---|---|---|
| id | INTEGER | PK | |
| user_id | INTEGER | FK → users.id, CASCADE, NOT NULL | |
| type | VARCHAR(64) | NOT NULL | `scan_completed`, `critical_finding`, `remediation_approved`, `remediation_executed`, `schedule_failed` |
| title | VARCHAR(255) | NOT NULL | |
| message | TEXT | NOT NULL | |
| related_finding_id | INTEGER | FK → security_findings.id, SET NULL | |
| related_scan_id | INTEGER | FK → scan_jobs.id, SET NULL | |
| is_read | BOOLEAN | NOT NULL, default false | |
| created_at | TIMESTAMPTZ | NOT NULL | |

Indexes: index on (`user_id`, `is_read`, `created_at` DESC).

## 17. scan_schedules

Recurring scan definitions (driven by Celery beat).

| Column | Type | Constraints | Notes |
|---|---|---|---|
| id | INTEGER | PK | |
| aws_account_id | INTEGER | FK → aws_accounts.id, CASCADE, NOT NULL | |
| name | VARCHAR(255) | NOT NULL | |
| cron_expression | VARCHAR(64) | NOT NULL | Standard 5-field cron, e.g. `0 2 * * *` (daily 02:00 UTC) |
| enabled | BOOLEAN | NOT NULL, default true | |
| last_run_at / next_run_at | TIMESTAMPTZ | NULL | |
| created_by | INTEGER | FK → users.id, SET NULL | |
| created_at / updated_at | TIMESTAMPTZ | NOT NULL | |

Indexes: UNIQUE (`aws_account_id`, `name`).
