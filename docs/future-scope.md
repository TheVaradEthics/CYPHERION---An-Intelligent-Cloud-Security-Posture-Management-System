# Future Scope

Ideas that are **not** part of this project, listed so the next team (or a viva examiner asking "what next?") has a concrete roadmap. Each item states what it would add and what it depends on.

## 1. Broader coverage

- **More AWS services:** EKS, DynamoDB, Secrets Manager, CloudFront, ELB/ALB, SNS/SQS, ElastiCache. Each needs an inventory collector plus rules — the rule engine is designed for this, but each service is real work.
- **Full CIS Benchmark coverage:** implement the remaining CIS AWS Foundations Benchmark v1.5.0 controls and get every mapping verified against the benchmark text, so the "mapping to be verified" labels can be removed.
- **Additional frameworks:** SOC 2, PCI DSS, HIPAA — as new `compliance_frameworks` rows plus control mappings, reusing the existing compliance mapper.
- **Multi-cloud:** Azure and GCP collectors behind the same rule/scoring/graph pipeline. This is the largest single extension; it needs a provider abstraction over the inventory layer.

## 2. Better risk and detection

- **Calibrated risk scoring:** replace heuristic weights with weights fitted to real incident/breach data, and publish the calibration method alongside the formula.
- **Real-time drift detection:** subscribe to CloudTrail / AWS Config events so configuration changes surface within minutes instead of at the next scheduled scan.
- **Runtime signals:** ingest GuardDuty findings and CloudTrail anomalies and correlate them with posture findings (a misconfiguration that is *actively being probed* should outrank an identical dormant one).
- **Data classification:** automatic sensitivity tagging (e.g. detecting PII-like data in bucket metadata/tags) instead of relying on operator tagging.

## 3. Stronger attack-path analysis

- **Deeper graph:** model IAM policy evaluation properly (including `AssumeRole` chains, permission boundaries and SCPs) instead of the current reachability approximation.
- **Exploitability evidence:** link findings to public exploit/advisory data where it exists, so the exploitability factor is evidence-based.
- **What-if analysis:** "if I fix this one finding, which paths disappear?" — recompute the graph per proposed fix to prioritise the fix with the biggest blast-radius reduction.

## 4. Remediation and workflow

- **More fix types:** auto-generated Terraform plans that can be applied through a proper plan/apply review, and pull-request-based remediation (open a PR with the fix instead of executing directly).
- **Ticketing integrations:** Jira/ServiceNow issues created from critical findings, with status synced back.
- **Approval policies:** multi-approver rules for high-risk fixes, time-boxed approvals, and break-glass procedures.

## 5. Platform hardening and scale

- **Production hardening:** TLS termination, rate limiting, secret management (e.g. Vault/AWS Secrets Manager), dependency scanning, and an external security review of Cypherion itself.
- **Scale:** horizontal workers, scan sharding by account/region, and a read replica for the dashboard.
- **SaaS multi-tenancy:** isolated tenants with per-tenant encryption, if the project ever leaves the single-deployment student context.

## 6. Usability

- **Natural-language querying:** "show me all public storage in production" answered from the findings store.
- **Executive reporting:** scheduled PDF posture reports emailed to stakeholders.
- **Onboarding wizard:** guided AWS role creation (CloudFormation template that creates the `CypherionReadOnly` role in one click, instead of the manual console steps in [`aws-iam-setup-guide.md`](aws-iam-setup-guide.md)).

## What will NOT change

- Read-only by default and approval-gated remediation are design principles, not temporary limits. Any future scope that weakens them needs an explicit, documented decision.
- Demo Mode stays clearly labelled and never mixed with live data.
