# Limitations

This page is deliberately honest. A security tool that over-claims is worse than one that states its limits.

## 1. Coverage

- **40+ rules, not the full benchmark.** The rule engine covers the most impactful CIS AWS Foundations Benchmark v1.5.0 checks across 8 services. It is not a complete implementation of the benchmark, and it does not claim to be. Only the control IDs 2.1.1, 2.1.3, 2.2.1, 2.3.1, 2.3.2, 3.1, 4.1, 4.2, 1.10 and 1.16 are asserted as verified mappings in this documentation; every other mapping is labelled "mapping to be verified against CIS AWS Foundations Benchmark v1.5.0".
- **8 AWS services only** (S3, EC2, IAM, RDS, VPC, CloudTrail, KMS, Lambda). Other services (e.g. EKS, DynamoDB, Secrets Manager, CloudFront) are not inventoried or checked.
- **AWS only.** No Azure, GCP or multi-cloud support.

## 2. Risk scoring is heuristic

- The 0–100 score weights (severity 40%, exposure 25%, sensitivity 15%, reachability 10%, exploitability 10%) are chosen by judgement. They have **not** been calibrated against real incident data or a labelled dataset.
- Data sensitivity depends on tags/classification the operator provides; untagged resources default to a neutral sensitivity, which can under-score a sensitive untagged bucket.
- The score is a **prioritisation aid**, not a measured probability of breach. Two deployments of Cypherion can score the same finding differently if their tagging differs.

## 3. Attack paths are a reachability model

- The graph shows what an attacker *could* reach given the current configuration (roles, policies, security groups). It does not prove exploitability, and it does not model runtime controls (WAF rules, GuardDuty findings, endpoint protection) or human factors (phishing).
- Paths are derived from the last scan; if the cloud changed since the scan, the graph is stale until the next scan.

## 4. Remediation is limited and gated

- Only findings with a defined CLI/Terraform fix can be remediated through the platform; the rest are "advise and fix manually".
- Execution runs in the worker with the credentials available to it; a failed execution leaves the finding open and records the error — it does not retry automatically.
- Remediation of live infrastructure always carries risk; the approval gate reduces it but does not eliminate it. Operators should still review the exact command before approving.

## 5. Detection scope

- **Posture, not runtime detection.** Cypherion finds misconfigurations; it does not detect active intrusions, malware, or anomalous API calls. It is not a replacement for GuardDuty, CloudTrail alerting, or an IDS.
- **Point-in-time scans.** Between scans, drift is invisible. Continuous monitoring here means *scheduled* rescans, not real-time event streaming.
- **No agent, no data-plane inspection.** Cypherion never inspects object contents, instance memory, or network traffic — by design (see the read-only policy in [`aws-iam-setup-guide.md`](aws-iam-setup-guide.md)) — so it cannot find secrets inside files or vulnerabilities inside running software.

## 6. Verification status (at the time of writing)

- **Not yet verified:** live-mode scanning against a real AWS account; end-to-end remediation execution against real AWS resources; performance on a large account (hundreds of resources); the full pytest suite and frontend build (see [`testing-report.md`](testing-report.md) — results to be filled in after running).
- **Verified by construction:** the Docker Compose topology is written and YAML-validated; the IAM policy is read-only by inspection (no write actions are present in the policy document); Demo Mode is data-separated by the `mode`/`source` columns.
- Nothing in this repo should be read as claiming a test result that [`testing-report.md`](testing-report.md) does not record.

## 7. Security of Cypherion itself

- This is a student project, not a hardened production system: JWT secret management, rate limiting, and dependency-vulnerability scanning are minimal. Do not expose the instance to the public internet without a reverse proxy, TLS, and a proper secret-management setup.
- The demo credentials (`demo@cypherion.local` / `Demo@1234`) are published in this repo by design for evaluation; change or disable the demo account before any non-demo deployment.
