# ER Diagram

## Entities (16 tables)

| Table | Purpose |
|---|---|
| `users` | Accounts that log in to Cypherion (admin/analyst/viewer) |
| `aws_accounts` | Connected AWS accounts (role ARN, ExternalId, `mode` demo/live) |
| `aws_regions` | Regions enabled per AWS account |
| `cloud_resources` | Inventoried AWS resources (one row per resource) |
| `security_rules` | Rule definitions (40+ CIS-mapped checks) |
| `scan_jobs` | One row per scan run (status, timing) |
| `scan_results` | Per-rule-per-scan outcome rows |
| `security_findings` | Violations found (the core fact table) |
| `risk_assessments` | 0–100 score + factor breakdown per finding |
| `attack_paths` | One row per discovered path |
| `attack_path_nodes` | Ordered nodes of a path |
| `compliance_frameworks` | CIS, NIST, ISO 27001 (and versions) |
| `compliance_controls` | Individual controls within a framework |
| `remediation_actions` | Proposed/approved/executed fixes |
| `audit_logs` | Append-only record of who did what |
| `notifications` | User-facing alerts |
| `scan_schedules` | Recurring scan definitions |

## Diagram

```mermaid
erDiagram
    users ||--o{ audit_logs : performs
    users ||--o{ remediation_actions : approves
    users ||--o{ notifications : receives
    users ||--o{ scan_jobs : triggers

    aws_accounts ||--o{ aws_regions : has
    aws_accounts ||--o{ cloud_resources : contains
    aws_accounts ||--o{ scan_jobs : scanned_by
    aws_accounts ||--o{ scan_schedules : scheduled_for

    aws_regions ||--o{ cloud_resources : located_in

    cloud_resources ||--o{ security_findings : violates
    cloud_resources ||--o{ attack_path_nodes : appears_in

    security_rules ||--o{ scan_results : evaluated_in
    security_rules ||--o{ security_findings : produces
    security_rules }o--o{ compliance_controls : maps_to

    scan_jobs ||--o{ scan_results : produces
    scan_jobs ||--o{ security_findings : generates

    security_findings ||--o{ risk_assessments : scored_by
    security_findings ||--o{ remediation_actions : fixed_by
    security_findings ||--o{ attack_path_nodes : part_of

    attack_paths ||--o{ attack_path_nodes : consists_of

    compliance_frameworks ||--o{ compliance_controls : contains

    scan_schedules ||--o{ scan_jobs : triggers
```

## Key relationships (in words)

- A **user** triggers many **scan jobs**, approves many **remediation actions**, receives many **notifications**, and performs many audited actions.
- An **AWS account** has many **regions**, many **resources**, many **scan jobs** and many **schedules**. Deleting an account cascades to its regions, resources, jobs and schedules (findings are retained for audit history — see [`database-documentation.md`](database-documentation.md)).
- A **cloud resource** belongs to one account and one region, and can have many **findings** across many scans.
- A **security rule** is evaluated in many **scan results** and produces many **findings**; it maps to many **compliance controls** (many-to-many — a rule can satisfy controls in more than one framework).
- A **scan job** produces many **scan results** (one per rule evaluated) and many **findings**.
- A **finding** has at most one current **risk assessment** (re-scored on re-scan; history is kept via the scan link), many **remediation actions** over its lifetime (propose → approve → execute, possibly retried), and appears in many **attack-path nodes**.
- An **attack path** is an ordered list of **attack-path nodes**, each node pointing at a resource and/or a finding.
- A **compliance framework** contains many **controls**; controls are the join point between rules and frameworks.
- **Audit logs** and **notifications** are append-mostly: they reference users and (where relevant) findings or jobs, but are never updated in place except for notification read-state.

## Normalisation notes

- The schema is in third normal form: resource attributes live once in `cloud_resources`; finding text lives once in `security_rules`; scores live once in `risk_assessments`.
- `security_findings` is the fact table — almost every analytical query (dashboard, compliance, reports) starts there and joins out to resources, rules, scores and accounts.
- Demo data is distinguished by `mode = 'demo'` / `source = 'synthetic'` on `aws_accounts` (and `mode` on findings/resources/paths) and propagated to findings via the account link, so no query can accidentally mix demo and live rows (see [`system-architecture.md`](system-architecture.md)).
