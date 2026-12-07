# Problem Statement

## The problem

Organisations move workloads to AWS for speed and scale, but the AWS shared-responsibility model leaves **configuration of the cloud** — who can access what, whether data is encrypted, whether activity is logged — squarely in the customer's hands. Cloud consoles expose hundreds of settings across dozens of services, and a single wrong setting can have outsized consequences:

- An S3 bucket with public read access can leak customer records, backups and credentials to anyone on the internet.
- An IAM user with an unused, unrotated access key, or a policy granting `*` on `*`, gives an attacker the keys to the account.
- A database without encryption, or a security group open to `0.0.0.0/0` on an administrative port, turns one mistake into a breach.
- CloudTrail disabled, or without log-file validation, means the breach may never be detected at all.

## Why the problem persists

1. **Scale and drift.** A cloud estate grows to hundreds of resources across accounts and regions; configurations drift after the initial setup, and no human can review them all continuously.
2. **Manual, point-in-time checks.** Many teams audit security only before an audit or after an incident. Misconfigurations introduced between audits sit undetected for months.
3. **Alert overload without context.** Raw scanner output lists every violation at the same volume. A critical public database and a harmless misconfiguration on a disposable test resource look identical, so teams cannot prioritise.
4. **No view of the attack chain.** Individual findings are reported in isolation. Nobody can see that a public bucket, an over-permissive role and an unencrypted database together form a path an attacker can actually walk.
5. **Fear of automated fixes.** Teams avoid auto-remediation tools because an automated change can break production. The result is that nothing is fixed automatically — and often nothing is fixed at all.
6. **Cost and complexity of existing tools.** Enterprise CSPM products are expensive, heavyweight, and built for large security teams — out of reach for the small teams and student-led projects that need them most.

## Problem definition

> *There is no lightweight, affordable system that continuously inventories an organisation's AWS resources, evaluates them against recognised security benchmarks, ranks the resulting findings by real contextual risk, shows how those findings combine into attack paths, and proposes fixes that a human explicitly approves — without ever writing to the customer's cloud by default.*

## Scope of this project

Cypherion addresses the problem for **AWS** (S3, EC2, IAM, RDS, VPC, CloudTrail, KMS, Lambda), for **misconfiguration and posture** (not runtime intrusion detection or malware analysis), and for **teams that need a demonstrable, self-hosted tool** — with a Demo Mode that works without any real AWS account. What it deliberately does **not** do is listed in [`limitations.md`](limitations.md).
