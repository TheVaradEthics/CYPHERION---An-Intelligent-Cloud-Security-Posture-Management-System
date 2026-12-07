# Objectives

## Primary objective

To design and build a working Cloud Security Posture Management (CSPM) platform for AWS that continuously discovers misconfigurations, ranks them by contextual risk, visualises attack paths, and supports human-approved remediation — deployable with Docker and demonstrable without a real AWS account.

## Specific objectives

1. **Multi-account, multi-region inventory.** Connect AWS accounts via a read-only cross-account IAM role (STS AssumeRole) and inventory resources across S3, EC2, IAM, RDS, VPC, CloudTrail, KMS and Lambda, in every configured region.
2. **Benchmark-mapped rule engine.** Implement 40+ security rules mapped to the CIS AWS Foundations Benchmark v1.5.0, each producing a structured finding with severity, affected resource, evidence and a recommended fix. (Where a control mapping has not been verified against the benchmark text, the documentation says so — see [`limitations.md`](limitations.md).)
3. **Contextual risk scoring.** Score every finding on a 0–100 scale that combines rule severity with exposure (public vs. private), data sensitivity, reachability (network path) and exploitability, so the riskiest findings surface first. The formula is documented in [`demo-and-viva-guide.md`](demo-and-viva-guide.md) and [`system-architecture.md`](system-architecture.md).
4. **Attack-path analysis.** Build a graph of resources, identities and trust relationships, and derive attack paths from exposed entry points to critical assets, rendered as an interactive graph in the frontend.
5. **Compliance reporting.** Map findings to CIS, NIST and ISO 27001 controls and report per-framework coverage and pass/fail status.
6. **Approval-gated remediation.** Generate a CLI command and a Terraform snippet for each fixable finding, and execute a fix only after an admin approves it; every approval, rejection and execution is written to the audit log.
7. **Continuous monitoring.** Support scheduled scans, scan history, change detection between scans, notifications and a full audit trail.
8. **Safe-by-default access.** The live AWS connection must be read-only, least-privilege, and revocable from the AWS side at any time (see [`aws-iam-setup-guide.md`](aws-iam-setup-guide.md)).
9. **Demo Mode.** Provide a fully synthetic AWS environment — labelled on every screen, never mixed with live findings — with a demo login (`demo@cypherion.local` / `Demo@1234`) and seed/reset endpoints, so the platform can be demonstrated and evaluated with no AWS account.
10. **Usable, deployable product.** Ship a React + TypeScript dashboard, a documented REST API (see [`api-documentation.md`](api-documentation.md)), Docker Compose deployment, and complete installation and testing documentation.

## Non-objectives

- Runtime threat detection, intrusion detection, or malware scanning (out of scope — this is posture, not detection-and-response).
- Automatic, unapproved changes to a customer's cloud.
- Support for cloud providers other than AWS.
- A production-grade, externally audited security certification of the platform itself.
