# Existing System Analysis

## 1. Manual review (the status quo for small teams)

**How it works:** An engineer opens the AWS console periodically and inspects buckets, security groups, IAM policies and logging settings by hand, sometimes with a spreadsheet checklist.

| Strengths | Weaknesses |
|---|---|
| No new tooling; uses existing console access | Does not scale past a handful of resources |
| Human judgement on ambiguous cases | Point-in-time only — drift between reviews is invisible |
| | No history, no trend, no audit trail |
| | Entirely dependent on one person's knowledge and availability |

**Verdict:** Unworkable as a control. It is the baseline Cypherion replaces, not a competitor.

## 2. AWS-native tools (Security Hub, AWS Config, GuardDuty, Inspector)

**How they work:** Managed AWS services that evaluate configuration (Config rules, Security Hub standards including CIS), detect threats (GuardDuty) and scan workloads (Inspector).

| Strengths | Weaknesses |
|---|---|
| Deep AWS integration; authoritative data | Cost scales with resource count; multi-account setup is non-trivial |
| Managed, always-on | Findings are numerous and weakly prioritised — alert overload |
| CIS and other standards built in | No unified attack-path view across findings |
| | Remediation is left to the operator (or to separate automation the team must build) |
| | Tied to AWS; the console UX is not a teaching/demo tool |

**Verdict:** The closest functional analogue. Cypherion does not try to out-perform them on coverage; it competes on **prioritisation, attack-path visualisation, approval-gated remediation workflow, and a self-hosted demo mode**.

## 3. Commercial CSPM platforms

**How they work:** Agentless SaaS platforms (e.g. Wiz, Orca, Prisma Cloud) that ingest cloud inventory, run thousands of checks, build attack graphs and offer remediation workflows.

| Strengths | Weaknesses |
|---|---|
| Very broad coverage, mature attack-graph engines | Enterprise pricing — out of reach for small teams and students |
| Strong compliance reporting | SaaS-only: your cloud inventory lives in a vendor's system |
| Automated remediation playbooks | Auto-remediation defaults can surprise operators |
| | Heavy onboarding; not demonstrable without a real cloud estate |

**Verdict:** The product-class reference for Cypherion's UX (dashboard, compliance views, remediation workflow). Cypherion is a deliberately smaller, self-hosted, read-only, approval-gated re-implementation of the *core loop*, not a feature clone.

## 4. Open-source scanners

**How they work:** CLI tools that run a set of declarative checks against an AWS account and print a report (one-shot, usually run by an engineer from a laptop).

| Strengths | Weaknesses |
|---|---|
| Free; transparent rule definitions | One-shot reports, no continuous monitoring or history |
| Easy to run once | No dashboard, no risk ranking, no attack paths |
| | No remediation workflow, no RBAC, no multi-user story |
| | Output is a flat list — the prioritisation problem remains |

**Verdict:** Good rule content, poor product. Cypherion takes the declarative-check pattern and wraps it in a persistent platform: database, scheduling, scoring, graphs, users and approvals.

## 5. Comparison summary

| Capability | Manual | AWS-native | Commercial CSPM | Open-source scanner | **Cypherion** |
|---|---|---|---|---|---|
| Continuous scanning | No | Yes | Yes | No | Yes (scheduled) |
| CIS-mapped rules | Manual | Yes | Yes | Yes | Yes (40+, v1.5.0) |
| Contextual risk scoring (0–100) | No | Limited | Yes | No | Yes |
| Attack-path graph | No | No | Yes | No | Yes |
| Approval-gated remediation | — | No | Partial | No | Yes |
| Read-only by default | — | Yes | Yes | Yes | Yes |
| Self-hosted / free to run | Yes | No (metered) | No | Yes | Yes |
| Demo Mode (no AWS account needed) | — | No | No | No | Yes |
| Compliance (CIS/NIST/ISO 27001) | Manual | Partial | Yes | Partial | Yes |

## 6. Conclusion

No existing option gives a small team a **continuous, prioritised, visual, approval-gated and demonstrable** posture system that runs on their own infrastructure. That gap is the design target of the proposed system (see [`proposed-system.md`](proposed-system.md)).
