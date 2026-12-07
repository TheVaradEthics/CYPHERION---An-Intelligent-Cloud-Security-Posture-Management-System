# Abstract

Cloud adoption has moved faster than cloud security practice. A single misconfigured storage bucket, an over-permissive identity policy, or an unencrypted database can expose an organisation's data to the public internet — and surveys of cloud breaches consistently trace the root cause to misconfiguration rather than to novel exploits. Yet most small and mid-sized teams still discover these mistakes manually, weeks after they are made, if at all.

**Cypherion** is a Cloud Security Posture Management (CSPM) platform for Amazon Web Services (AWS) that automates this discovery. It connects to one or more AWS accounts through a read-only cross-account IAM role, inventories cloud resources, and evaluates them against 40+ security rules mapped to the **CIS AWS Foundations Benchmark v1.5.0**. Each violation is scored on a contextual 0–100 risk scale that accounts for exposure, data sensitivity, reachability and exploitability — not just the severity of the rule in isolation. Findings are then linked into an **attack-path graph** that shows how an attacker could chain individual weaknesses into a route to a critical asset, and each finding is mapped to the **MITRE ATT&CK** framework and to compliance controls from CIS, NIST and ISO 27001.

Crucially, Cypherion never changes anything in a customer's cloud on its own. Every remediation is proposed as a CLI command and a Terraform snippet and executes only after an administrator explicitly approves it. Continuous monitoring, scheduled rescans, notifications, audit logs and CSV/JSON/PDF reporting complete the loop. A clearly labelled **Demo Mode** with fully synthetic data lets the platform be evaluated and demonstrated without any real AWS account.

The system is built as a full-stack application — React + TypeScript frontend, Python 3.12 + FastAPI backend, PostgreSQL, and Celery + Redis for background scan jobs — and is deployable with a single `docker compose up` command.

**Keywords:** Cloud Security Posture Management (CSPM), AWS, misconfiguration, CIS Benchmark, risk scoring, attack-path analysis, MITRE ATT&CK, least privilege, remediation.
