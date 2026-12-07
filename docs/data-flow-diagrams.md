# Data Flow Diagrams

## Conventions

- **Level 0 (context):** the whole system as one process, with external entities.
- **Level 1:** the major processes inside Cypherion.
- **Level 2:** the scan pipeline in detail (the most important flow).
- Data stores are the PostgreSQL tables; the full schema is in [`er-diagram.md`](er-diagram.md) and [`database-documentation.md`](database-documentation.md).

## Level 0 — Context diagram

```mermaid
flowchart LR
    Admin([Admin]) -->|manages accounts, approves fixes| C[(Cypherion)]
    Analyst([Analyst]) -->|runs scans, reviews findings| C
    Viewer([Viewer]) -->|views dashboards & reports| C
    AWS([AWS Account]) -->|read-only inventory data| C
    C -->|remediation commands (approved only)| AWS
    C -->|reports CSV/JSON/PDF| Admin
    C -->|notifications| Analyst
```

External entities: Admin, Analyst, Viewer (the three roles), the AWS account, and the report/notification consumers. The only flow *into* AWS is an approved remediation command; everything else is read-only.

## Level 1 — Major processes

```mermaid
flowchart TB
    U([Users]) --> P1[1. Authenticate & Authorise]
    P1 --> P2[2. Manage AWS Accounts]
    P2 --> D1[(aws_accounts<br/>aws_regions)]
    P2 --> P3[3. Inventory & Scan]
    P3 --> AWS([AWS APIs<br/>read-only])
    AWS --> P3
    P3 --> D2[(cloud_resources<br/>scan_jobs, scan_results)]
    P3 --> P4[4. Evaluate Rules]
    P4 --> D3[(security_findings)]
    P4 --> P5[5. Score Risk]
    P5 --> D4[(risk_assessments)]
    P4 --> P6[6. Build Attack Paths]
    P6 --> D5[(attack_paths<br/>attack_path_nodes)]
    P4 --> P7[7. Map Compliance]
    P7 --> D6[(compliance_controls<br/>compliance_frameworks)]
    D3 --> P8[8. Remediate<br/>approval-gated]
    P8 -->|approved only| AWS
    P8 --> D7[(remediation_actions)]
    D3 --> P9[9. Report & Notify]
    P9 --> D8[(notifications<br/>audit_logs)]
    P9 --> U
    P3 --> P10[10. Monitor<br/>schedules & history]
    P10 --> D9[(scan_schedules)]
```

## Level 2 — Scan pipeline (detail)

```mermaid
flowchart LR
    A[Scan requested<br/>manual or scheduled] --> B[Enqueue Celery task]
    B --> C[AssumeRole via STS<br/>temporary credentials]
    C --> D[Inventory per service<br/>per region]
    D --> E[Store / update<br/>cloud_resources]
    E --> F[Run 40+ rules]
    F --> G[Create findings<br/>security_findings]
    G --> H[Score risk 0-100<br/>risk_assessments]
    G --> I[Build attack paths<br/>attack_paths]
    G --> J[Map compliance<br/>controls]
    H --> K[Update scan_job<br/>status = completed]
    I --> K
    J --> K
    K --> L[Notify + audit log]
```

## Data flows per process

| Flow | From → To | Content |
|---|---|---|
| Login | User → Auth | Email + password; returns JWT |
| Account connect | Admin → AWS Accounts | Role ARN, ExternalId, account alias; verified with a test `AssumeRole` + `sts:GetCallerIdentity` |
| Inventory | AWS APIs → Inventory | Resource metadata (IDs, ARNs, configuration, tags) — never object contents |
| Findings | Rule engine → DB | Rule ID, resource, severity, evidence, recommended fix |
| Scores | Risk engine → DB | 0–100 score + factor breakdown per finding |
| Paths | Graph builder → DB | Ordered node list from entry point to critical asset |
| Remediation | Admin approval → AWS | CLI/Terraform execution, only after approval; result + re-scan outcome |
| Reports | Report service → User | CSV/JSON/PDF of findings/compliance for a chosen account and date range |
| Notifications | Monitoring → User | Scan completed, new critical finding, remediation approved/executed |

## Trust boundaries

1. **Browser ↔ API:** JWT in the `Authorization` header; CORS restricted to configured origins.
2. **Backend ↔ AWS:** STS temporary credentials, scoped to the read-only role, held only in worker memory.
3. **Demo ↔ Live:** the `mode` (`demo`/`live`) and `source` (`synthetic`/`aws`) columns on accounts/findings; every list endpoint filters by them and the frontend shows a Demo banner whenever demo data is displayed.
