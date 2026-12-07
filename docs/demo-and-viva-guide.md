# Demo & Viva Guide

## 1. The 10-minute demo

Total: 10 minutes. Rehearse it twice. The demo uses **Demo Mode only** — no real AWS account, no real data.

| Time | What to do | What to say |
|---|---|---|
| 0:00–1:00 | Open <http://localhost:3000>, log in as `demo@cypherion.local` / `Demo@1234`. Point at the **Demo banner**. | "Cypherion is a CSPM platform for AWS. This is Demo Mode — fully synthetic data, clearly labelled, never mixed with live findings." |
| 1:00–2:30 | Dashboard: posture score, findings by severity, trend. | "One scan gives a posture score and a prioritised list. The score is contextual — the same misconfiguration scores differently on different resources." |
| 2:30–4:30 | Findings list, sorted by risk. Open the top finding (public S3 bucket, risk ~92). Show evidence, CIS control, MITRE technique. | "This bucket is public *and* holds backups — that is why it scores 92, not just because the rule is Critical. The evidence is the exact configuration that triggered it." |
| 4:30–6:30 | Attack-path view. Trace the path: public bucket → IAM role → RDS database. | "Findings in isolation are a list. The graph shows the chain an attacker could walk — this is what makes the top finding urgent." |
| 6:30–7:30 | Compliance view: CIS / NIST / ISO 27001 coverage. | "Every finding maps to compliance controls, so the same scan answers the audit question too." |
| 7:30–9:00 | Remediation: open the fix proposal (CLI + Terraform), explain the approval gate. Approve it as admin (demo), show the status change. | "Nothing is fixed automatically. A fix is proposed, an admin approves, only then it executes, and a re-scan verifies it. Every step is in the audit log." |
| 9:00–10:00 | Architecture slide (one diagram) + close. | "React frontend, FastAPI backend, Postgres, Celery workers. Live mode connects through a read-only cross-account role — the platform cannot write to your cloud." |

**If something breaks live:** say so, show the API docs at `/docs` and the health endpoint, and fall back to the screenshots/architecture diagrams. Do not pretend a broken demo worked.

## 2. Likely viva questions + model answers

### What is CSPM?
Cloud Security Posture Management: continuously inventorying cloud resources, checking them against security benchmarks, prioritising the findings, and fixing them — because in the cloud, misconfiguration (not novel exploits) is the leading cause of breaches. Cypherion implements the full loop: discover → assess → prioritise → remediate (approval-gated) → monitor.

### How does the risk scoring work?
`risk = severity×0.40 + exposure×0.25 + sensitivity×0.15 + reachability×0.10 + exploitability×0.10`, on a 0–100 scale. Severity is a property of the *rule*; the other four factors are properties of the *resource*. A public bucket holding backups scores far higher than the same violation on an empty private test bucket. Honest caveat: the weights are heuristic, not calibrated against incident data — the score is a prioritisation aid, not a measured breach probability. Full formula: [`system-architecture.md`](system-architecture.md).

### What is an attack path, and how is it built?
A directed graph whose nodes are resources, identities and trust relationships, and whose edges are "can reach / can assume / can read". The builder starts from exposed entry points (public resources, over-permissive identities) and searches for routes to critical assets (databases, sensitive buckets). It is a *reachability model* — it shows what an attacker could reach given the configuration — not a proof of exploitability, and it is only as fresh as the last scan.

### Why is the AWS access read-only? Why not just use an admin key?
Two reasons. **Blast radius:** a compromised scanner credential with write access could be used to change or destroy infrastructure; read-only bounds the damage. **Trust:** customers will not hand a tool the ability to change production. The IAM policy (see [`aws-iam-setup-guide.md`](aws-iam-setup-guide.md)) grants only `Describe*`/`Get*`/`List*` actions — no writes, no object-content reads (`s3:GetObject` is absent), no secret retrieval. Remediation is the one exception, and it is approval-gated and executed as a separate, audited step.

### How does cross-account access work (STS AssumeRole)?
The target account has a role (`CypherionReadOnly`) whose trust policy allows only a specific principal **and** only when the correct ExternalId is presented — the ExternalId prevents the confused-deputy problem. Cypherion calls `sts:AssumeRole`, gets temporary credentials (typically 1 hour), and uses them for Boto3 read calls. The credentials live only in worker memory. The role can be revoked from the AWS side at any time by deleting it or editing the trust policy.

### Demo Mode vs. live mode — how do you keep them separate?
Every account carries a `mode` column (`live` or `demo`) and a `source` column (`aws` or `synthetic`); findings, resources and paths link to their account, so every query filters by it. The frontend shows a Demo banner whenever demo data is displayed, and the demo seed/reset endpoints require `DEMO_MODE=true`. A demo finding can never appear in a live report, and vice versa.

### Which CIS controls does it cover, and how honest is the mapping?
40+ rules across 8 services, mapped to CIS AWS Foundations Benchmark v1.5.0. Only ten control IDs are asserted as verified in this documentation (2.1.1, 2.1.3, 2.2.1, 2.3.1, 2.3.2, 3.1, 4.1, 4.2, 1.10, 1.16); every other mapping is labelled "mapping to be verified against CIS AWS Foundations Benchmark v1.5.0" in the code and the UI. A wrong benchmark citation in a security tool is worse than an unverified one.

### What is MITRE ATT&CK doing here?
It turns a configuration checklist into a threat story: a public bucket is not just "non-compliant", it enables T1530 Data from Cloud Storage; an over-permissive role enables T1078 Valid Accounts. Only technique IDs the author is confident are real are used (T1078, T1580, T1552, T1530, T1526); anything else is described generically by tactic.

### Why Celery + Redis? Why not run scans in the API request?
Scans take minutes and call dozens of AWS APIs. Running them in the request would time out the HTTP call and block the API for every other user. The API enqueues a job and returns immediately; the worker runs the scan, and the frontend reads the result from the database. Beat handles scheduled scans the same way.

### Why PostgreSQL, and why is SQLite only for local development?
Postgres gives real concurrency, JSONB for configuration snapshots, and reliable behaviour under multiple workers. SQLite is a single-file convenience for a laptop demo; it does not handle concurrent writers well and is not suitable for the worker + API + beat topology.

### What are the limitations?
See [`limitations.md`](limitations.md): partial benchmark coverage, heuristic scoring, reachability-model attack paths, posture-only (no runtime detection), point-in-time scans, and — at the time of writing — live-mode AWS verification not yet completed. The testing report ([`testing-report.md`](testing-report.md)) records what was actually run; nothing in this repo invents a test result.

### What would you do next?
See [`future-scope.md`](future-scope.md): full CIS coverage with verified mappings, real-time drift detection via CloudTrail/Config events, calibrated risk weights, deeper IAM policy evaluation in the attack graph, and a one-click CloudFormation template for the read-only role.

## 3. Demo checklist (before the viva)

- [ ] `docker compose up --build` succeeds from a clean checkout; all 6 services healthy.
- [ ] `curl http://localhost:8000/health` returns `status: ok`.
- [ ] Demo login works; Demo banner is visible.
- [ ] Demo data seeded (`POST /api/v1/demo/seed` or the UI control).
- [ ] Top finding, attack-path graph and compliance view all render.
- [ ] You can name the risk formula and the five factors without notes.
- [ ] You can explain the IAM trust policy and ExternalId in one minute.
- [ ] You have read [`limitations.md`](limitations.md) and can state three limitations honestly.
