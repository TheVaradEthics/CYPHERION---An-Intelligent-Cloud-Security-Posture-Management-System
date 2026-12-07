# Literature Review

## 1. Cloud Security Posture Management (CSPM)

CSPM is the practice of continuously assessing cloud environments for misconfigurations and compliance violations, and guiding their correction. The concept emerged because the cloud's core risk shifted from infrastructure vulnerabilities to **configuration errors**: the cloud provider secures the infrastructure, but the customer configures access, encryption and logging — and gets it wrong often enough that misconfiguration is repeatedly cited as a leading cause of cloud data breaches.

The literature and industry guidance converge on the same CSPM loop:

1. **Discover** — inventory every resource across accounts and regions.
2. **Assess** — evaluate each resource against a policy/benchmark.
3. **Prioritise** — rank findings by risk, not by raw count.
4. **Remediate** — fix, with human oversight where the change is risky.
5. **Monitor** — repeat continuously, because cloud state drifts.

Cypherion implements this loop end-to-end (see [`proposed-system.md`](proposed-system.md)). The differentiators this project adds to the standard loop are contextual risk scoring (step 3) and attack-path graphing, which most textbook CSPM descriptions treat as separate disciplines.

## 2. The CIS AWS Foundations Benchmark v1.5.0

The Center for Internet Security (CIS) Benchmarks are consensus configuration baselines. The AWS Foundations Benchmark v1.5.0 organises recommendations into sections — IAM (section 1), Storage (section 2), Logging (section 3), Monitoring (section 4) and Networking (section 5) — each control written as a checkable statement (for example, that access keys should be rotated, that S3 buckets should block public access, or that CloudTrail should be enabled in all regions).

Cypherion maps its rules to this benchmark. The control IDs named in this documentation are limited to the ones the author is confident about — 2.1.1, 2.1.3, 2.2.1, 2.3.1, 2.3.2, 3.1, 4.1, 4.2, 1.10 and 1.16 — and every other mapping is described as "mapping to be verified against CIS AWS Foundations Benchmark v1.5.0" rather than asserted. This is a deliberate honesty rule for a student project: a wrong benchmark citation in a security tool is worse than an unverified one. The full rule-to-control table lives in the rule definitions (see [`api-documentation.md`](api-documentation.md) and the backend rule modules); the mapping table is a living artefact, not a claim of full benchmark coverage.

## 3. MITRE ATT&CK

MITRE ATT&CK is a knowledge base of adversary tactics and techniques, organised by tactic (Reconnaissance, Initial Access, Persistence, Privilege Escalation, Defence Evasion, Credential Access, Discovery, Collection, Exfiltration, Impact, and others). Mapping a misconfiguration to the technique it enables turns a configuration checklist into a threat story: a public S3 bucket is not just "non-compliant", it is an enabler of **T1530 Data from Cloud Storage**; an over-permissive IAM role is an enabler of **T1078 Valid Accounts**.

This documentation references only technique IDs the author is confident are real:

| Technique | Name | Why it matters here |
|---|---|---|
| T1078 | Valid Accounts | Stolen or over-permissive credentials used to log in as a legitimate identity |
| T1580 | Cloud Infrastructure Discovery | An attacker enumerates cloud resources, accounts and regions |
| T1552 | Unsecured Credentials | Credentials left in code, config or public storage |
| T1530 | Data from Cloud Storage | Data exfiltrated from cloud storage such as S3 |
| T1526 | Cloud Service Discovery | An attacker discovers which cloud services and resources exist |

Any other technique is described generically (by tactic and behaviour) rather than by an ID the author cannot verify. The mapping is an aid to prioritisation and to viva discussion, not a claim that Cypherion performs adversary emulation.

## 4. Risk scoring: from severity to context

A rule's static severity (Critical/High/Medium/Low) is a property of the *rule*. The *risk* of a specific finding depends on the resource it affects: a Critical rule on an isolated, empty, private resource is less urgent than a High rule on a public, internet-reachable database holding customer data. The literature on risk assessment (likelihood × impact) supports this: Cypherion's 0–100 score combines severity with four contextual factors — exposure, data sensitivity, reachability and exploitability — each weighted and documented (see [`system-architecture.md`](system-architecture.md) and [`demo-and-viva-guide.md`](demo-and-viva-guide.md)). The weights are heuristic and disclosed as such; they have not been calibrated against incident data, and [`limitations.md`](limitations.md) says so plainly.

## 5. Attack-path and graph analysis

Graph-based attack-path analysis treats identities, resources and trust relationships as nodes and edges, then searches for paths from an attacker-controlled entry point to a high-value asset. It is the same idea behind "bloodhound"-style Active Directory analysis, applied to cloud IAM and network topology. Cypherion builds this graph from its inventory (roles, policies, security groups, buckets, databases) and renders it with React Flow. The graph is a *reachability model* — it shows what an attacker *could* reach given the current configuration — not a proof of exploitability.

## 6. Related approaches and what this project takes from them

- **Cloud provider native tools** (e.g. AWS Security Hub, AWS Config, GuardDuty) are the reference implementation for rule content and for the read-only, event-driven assessment pattern. Cypherion is provider-native in spirit but cross-account by design and self-hosted.
- **Open-source posture scanners** established the pattern of declarative, benchmark-mapped checks run on a schedule. Cypherion adopts the pattern and adds the risk-scoring and graph layers.
- **Commercial CSPM platforms** established the dashboard, compliance-mapping and remediation-workflow UX that Cypherion's frontend follows. Cypherion deliberately does not copy their auto-remediation defaults: every fix here is approval-gated.

## 7. Gaps this project addresses

The reviewed material treats scanning, risk ranking, attack-path analysis and remediation as four separate tools or four separate chapters. The gap Cypherion targets is a **single, lightweight, self-hosted system that does all four, safely (read-only, approval-gated), for AWS, with a demo mode** — aimed at teams that cannot adopt an enterprise CSPM. The honest scope of that claim, and what was not verified, is recorded in [`limitations.md`](limitations.md).
