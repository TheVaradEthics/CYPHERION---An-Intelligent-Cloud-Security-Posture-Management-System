# Use Case Diagrams

## Actors

| Actor | Description |
|---|---|
| **Admin** | Full control: users, accounts, approvals, schedules, demo seed/reset |
| **Analyst** | Operates scans and findings; proposes remediation; generates reports |
| **Viewer** | Read-only access to dashboards, findings and reports |
| **Scheduler** (system) | Celery beat — fires scheduled scans without a human |
| **AWS** (system) | External system — provides read-only inventory data, receives approved remediation |

Analyst inherits everything Viewer can do; Admin inherits everything Analyst can do.

## Use case diagram

```mermaid
flowchart TB
    Admin([Admin])
    Analyst([Analyst])
    Viewer([Viewer])
    Scheduler([Scheduler])
    AWS([AWS])

    subgraph Cypherion
        UC1((Register / Login))
        UC2((Manage AWS Accounts))
        UC3((Run Scan))
        UC4((View Findings & Risk))
        UC5((View Attack Paths))
        UC6((View Compliance))
        UC7((Propose Remediation))
        UC8((Approve / Execute Remediation))
        UC9((Generate Reports))
        UC10((Manage Scan Schedules))
        UC11((View Notifications & Audit Log))
        UC12((Seed / Reset Demo Data))
        UC13((View Monitoring History))
    end

    Viewer --> UC1
    Viewer --> UC4
    Viewer --> UC5
    Viewer --> UC6
    Viewer --> UC9
    Viewer --> UC11
    Viewer --> UC13

    Analyst --> UC1
    Analyst --> UC3
    Analyst --> UC4
    Analyst --> UC5
    Analyst --> UC6
    Analyst --> UC7
    Analyst --> UC9
    Analyst --> UC11
    Analyst --> UC13

    Admin --> UC1
    Admin --> UC2
    Admin --> UC3
    Admin --> UC7
    Admin --> UC8
    Admin --> UC9
    Admin --> UC10
    Admin --> UC11
    Admin --> UC12
    Admin --> UC13

    Scheduler --> UC3
    UC3 --> AWS
    UC8 --> AWS
```

## Key use cases (summarised)

| Use case | Actor | Precondition | Main flow | Postcondition |
|---|---|---|---|---|
| UC-01 Register / Login | Any user | — | Submit credentials → JWT issued | Authenticated session with role |
| UC-02 Manage AWS Accounts | Admin | Logged in as admin | Provide role ARN + ExternalId → test AssumeRole → account stored | Account available for scanning |
| UC-03 Run Scan | Analyst+ | Account connected | Choose account/regions → scan queued → worker runs it | Scan job completes; findings stored |
| UC-04 View Findings & Risk | Any role | Scan completed | Filter/sort by risk, severity, service | Prioritised finding list |
| UC-05 View Attack Paths | Any role | Scan completed | Open attack-path view → interactive graph | Path from entry point to asset understood |
| UC-06 View Compliance | Any role | Scan completed | Choose framework (CIS/NIST/ISO 27001) | Per-control pass/fail shown |
| UC-07 Propose Remediation | Analyst+ | Finding is fixable | Review CLI + Terraform proposal | Remediation action in `pending_approval` |
| UC-08 Approve / Execute | Admin only | Proposal exists | Admin approves → worker executes → re-scan verifies | Finding fixed or re-opened with reason |
| UC-09 Generate Reports | Any role | Findings exist | Choose format (CSV/JSON/PDF) and scope | Report file available to download |
| UC-10 Manage Schedules | Admin | Account connected | Create/edit cron-style schedule | Beat fires scans automatically |
| UC-12 Seed / Reset Demo | Admin | Demo Mode enabled | Seed creates synthetic data; reset wipes it | Demo environment ready / clean |

## Notes

- Every use case that mutates state writes an `audit_logs` row (actor, action, target, timestamp).
- UC-08 is the only use case that writes to AWS, and it is the only one restricted to Admin — this is the system's central safety property.
- The Scheduler actor (Celery beat) can only trigger UC-03; it cannot approve remediation or change accounts.
