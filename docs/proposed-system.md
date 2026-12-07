# Proposed System

## Overview

Cypherion is a self-hosted CSPM platform for AWS. A user connects an AWS account once (a read-only cross-account IAM role), and the platform inventories the account, evaluates every resource against 40+ CIS-mapped rules, scores each finding by contextual risk, links findings into attack paths, maps them to compliance frameworks, and proposes fixes that only execute after a human approves them. Everything runs on a schedule, with history, notifications and audit logs. A Demo Mode with synthetic data makes the whole system demonstrable without any AWS account.

## System outline

```
Connect account (read-only role)
        │
        ▼
Inventory resources (S3, EC2, IAM, RDS, VPC, CloudTrail, KMS, Lambda)
        │
        ▼
Evaluate 40+ CIS-mapped rules ──► Findings (severity, evidence, fix)
        │
        ├─► Contextual risk scoring (0–100)
        ├─► Attack-path graph (entry point → critical asset)
        ├─► Compliance mapping (CIS / NIST / ISO 27001)
        └─► MITRE ATT&CK mapping
        │
        ▼
Dashboard: prioritised findings, posture score, trends
        │
        ▼
Remediation proposal (CLI + Terraform) ──► Admin approval ──► Execute ──► Re-scan to verify
        │
        ▼
Reports (CSV / JSON / PDF) · Notifications · Audit log
```

## Functional requirements

| ID | Requirement |
|---|---|
| FR-01 | Register/login with JWT; roles admin, analyst, viewer (RBAC enforced on every endpoint) |
| FR-02 | Connect an AWS account via cross-account IAM role + ExternalId; list and delete accounts; enable/disable regions |
| FR-03 | Inventory resources across the 8 supported services and all enabled regions |
| FR-04 | Run scans on demand and on schedule; list scan jobs and their status |
| FR-05 | Evaluate 40+ rules; store findings with severity, evidence and recommended fix |
| FR-06 | Compute a 0–100 contextual risk score per finding and an account posture score |
| FR-07 | Build and display attack paths as an interactive graph |
| FR-08 | Map findings to CIS, NIST and ISO 27001 controls; show per-framework compliance |
| FR-09 | Propose remediation (CLI + Terraform); approve/reject; execute only after approval; re-scan to verify |
| FR-10 | Generate reports (CSV, JSON, PDF); list and download them |
| FR-11 | Scheduled scans, scan history, notifications, audit log |
| FR-12 | Demo Mode: seed/reset synthetic data; demo login; synthetic data clearly labelled and never mixed with live findings |

## Non-functional requirements

| ID | Requirement |
|---|---|
| NFR-01 | **Safety:** live AWS access is read-only and least-privilege; no write/delete; no access to object contents or secrets (see [`aws-iam-setup-guide.md`](aws-iam-setup-guide.md)) |
| NFR-02 | **Human gate:** no remediation executes without explicit admin approval |
| NFR-03 | **Separation:** demo data and live data are stored and displayed separately |
| NFR-04 | **Auditability:** every approval, execution, login and account change is written to the audit log |
| NFR-05 | **Deployability:** full stack starts with `docker compose up`; Docker-free local path documented for Windows and Linux |
| NFR-06 | **Performance:** a scan of a small demo account completes in minutes on a single host; scans run in background workers, never blocking the API |
| NFR-07 | **Usability:** a new user can log in as demo, run a scan and understand the top risk within 10 minutes (see [`demo-and-viva-guide.md`](demo-and-viva-guide.md)) |

## Users and roles

| Role | Can do |
|---|---|
| **Admin** | Everything: manage users and accounts, approve and execute remediation, manage schedules, seed/reset demo data |
| **Analyst** | Run scans, view all findings/risks/paths/compliance, propose remediation, generate reports; cannot approve or execute fixes |
| **Viewer** | Read-only: dashboards, findings, reports; cannot run scans or change anything |

## Advantages over the existing systems

1. **Prioritisation, not just detection** — contextual 0–100 scoring instead of a flat violation list.
2. **The attack chain, not isolated alerts** — a graph showing how findings combine.
3. **Safe by construction** — read-only AWS access and approval-gated fixes remove the two reasons teams avoid posture tools.
4. **Demonstrable anywhere** — Demo Mode needs no AWS account, no cloud spend and no real data.
5. **Self-hosted and inspectable** — the whole stack (code, data, deployment) runs on one machine; nothing is sent to a vendor.

## Assumptions and dependencies

- The operator has (or can create) an AWS account for live mode; Demo Mode needs none.
- The backend can reach AWS APIs from its host (outbound HTTPS); if the host is offline, only Demo Mode works.
- PostgreSQL is used in Docker/production; SQLite is a development convenience only.
- CIS control mappings are verified only for the control IDs listed in [`literature-review.md`](literature-review.md); all other mappings are labelled "to be verified".
