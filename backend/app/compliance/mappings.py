"""Compliance control mappings: framework control -> catalogue rule IDs.

Honesty policy:
- CIS: only the 10 controls verified against CIS AWS Foundations Benchmark
  v1.5.0 carry verified=True. They are exactly the verified rules.
- NIST CSF: only CSF category codes we are confident exist are used
  (ID.AM, PR.AC, PR.DS, DE.CM, RS.AN, ID.RA). Every NIST mapping is
  verified=False with a note — CSF-to-rule mapping is our judgement, not
  an audited crosswalk.
- ISO/IEC 27001: Annex A codes are given with verified=False and the note
  "control mapping to be verified against ISO/IEC 27001:2022 Annex A".
"""
from __future__ import annotations

CIS_BENCHMARK = "CIS AWS Foundations Benchmark v1.5.0"
NIST_NOTE = "CSF category mapping is our judgement, not an audited crosswalk; verified=False."
ISO_NOTE = "control mapping to be verified against ISO/IEC 27001:2022 Annex A"

# control_id -> {title, severity, rule_ids, verified, note}
CIS_MAPPINGS: dict[str, dict] = {
    "2.1.1": {"title": "Ensure S3 buckets are not publicly accessible", "severity": "critical",
              "rule_ids": ["CYP-S3-001"], "verified": True, "note": ""},
    "2.1.3": {"title": "Ensure S3 bucket server access logging is enabled", "severity": "medium",
              "rule_ids": ["CYP-S3-002"], "verified": True, "note": ""},
    "2.2.1": {"title": "Ensure EBS volumes are encrypted", "severity": "high",
              "rule_ids": ["CYP-EC2-003"], "verified": True, "note": ""},
    "2.3.1": {"title": "Ensure RDS instances are not publicly accessible", "severity": "critical",
              "rule_ids": ["CYP-RDS-001"], "verified": True, "note": ""},
    "2.3.2": {"title": "Ensure RDS storage is encrypted", "severity": "high",
              "rule_ids": ["CYP-RDS-002"], "verified": True, "note": ""},
    "3.1": {"title": "Ensure CloudTrail is enabled in all regions", "severity": "critical",
            "rule_ids": ["CYP-CT-001"], "verified": True, "note": ""},
    "4.1": {"title": "Ensure no security groups allow ingress from 0.0.0.0/0 to port 22",
            "severity": "critical", "rule_ids": ["CYP-EC2-001"], "verified": True, "note": ""},
    "4.2": {"title": "Ensure no security groups allow ingress from 0.0.0.0/0 to port 3389",
            "severity": "critical", "rule_ids": ["CYP-EC2-002"], "verified": True, "note": ""},
    "1.10": {"title": "Ensure MFA is enabled for all IAM users with console access",
             "severity": "high", "rule_ids": ["CYP-IAM-001"], "verified": True, "note": ""},
    "1.16": {"title": "Ensure IAM policies do not allow full administrative privileges",
             "severity": "high", "rule_ids": ["CYP-IAM-002"], "verified": True, "note": ""},
}

NIST_MAPPINGS: dict[str, dict] = {
    "PR.AC-1": {"title": "Identities and credentials are managed for authorized users",
                "severity": "high", "rule_ids": ["CYP-IAM-001"], "verified": False, "note": NIST_NOTE},
    "PR.AC-4": {"title": "Access permissions are managed with least privilege",
                "severity": "high", "rule_ids": ["CYP-IAM-002", "CYP-IAM-006"], "verified": False, "note": NIST_NOTE},
    "DE.CM-1": {"title": "Networks and network services are monitored",
                "severity": "medium", "rule_ids": ["CYP-VPC-001", "CYP-CT-001"], "verified": False, "note": NIST_NOTE},
    "PR.DS-1": {"title": "Data at rest is protected",
                "severity": "high", "rule_ids": ["CYP-RDS-002", "CYP-S3-003", "CYP-EC2-003"], "verified": False, "note": NIST_NOTE},
    "ID.RA-1": {"title": "Vulnerabilities in the environment are identified and documented",
                "severity": "high", "rule_ids": ["CYP-S3-005"], "verified": False, "note": NIST_NOTE},
    "RS.AN-1": {"title": "Notifications from detection systems are investigated",
                "severity": "medium", "rule_ids": ["CYP-CT-002"], "verified": False, "note": NIST_NOTE},
    "ID.AM-1": {"title": "Devices and systems are inventoried",
                "severity": "low", "rule_ids": ["CYP-EC2-007"], "verified": False, "note": NIST_NOTE},
}

ISO_MAPPINGS: dict[str, dict] = {
    "A.5.15": {"title": "Access control — access to information restricted",
               "severity": "high", "rule_ids": ["CYP-S3-001"], "verified": False, "note": ISO_NOTE},
    "A.8.15": {"title": "Logging — logs are recorded and protected",
               "severity": "medium", "rule_ids": ["CYP-CT-001"], "verified": False, "note": ISO_NOTE},
    "A.8.24": {"title": "Cryptography — use of cryptography",
               "severity": "high", "rule_ids": ["CYP-KMS-001"], "verified": False, "note": ISO_NOTE},
    "A.8.2": {"title": "Privileged access rights restricted",
              "severity": "high", "rule_ids": ["CYP-IAM-002"], "verified": False, "note": ISO_NOTE},
    "A.9.2": {"title": "User access provisioning and privileged access management",
              "severity": "high", "rule_ids": ["CYP-IAM-006"], "verified": False, "note": ISO_NOTE},
    "A.12.4": {"title": "Logging and monitoring of events",
               "severity": "medium", "rule_ids": ["CYP-CT-003"], "verified": False, "note": ISO_NOTE},
    "A.13.1": {"title": "Network security management",
               "severity": "medium", "rule_ids": ["CYP-VPC-004"], "verified": False, "note": ISO_NOTE},
    "A.18.1": {"title": "Compliance with legal and contractual requirements",
               "severity": "medium", "rule_ids": ["CYP-KMS-001"], "verified": False, "note": ISO_NOTE},
}

FRAMEWORK_MAPPINGS: dict[str, dict[str, dict]] = {
    "CIS": CIS_MAPPINGS,
    "NIST": NIST_MAPPINGS,
    "ISO27001": ISO_MAPPINGS,
}

FRAMEWORK_VERSIONS = {
    "CIS": CIS_BENCHMARK,
    "NIST": "NIST CSF 2.0",
    "ISO27001": "ISO/IEC 27001:2022",
}


def mappings_for(framework: str) -> dict[str, dict]:
    return dict(FRAMEWORK_MAPPINGS.get(framework, {}))


def rules_for_control(framework: str, control_id: str) -> list[str]:
    return list(FRAMEWORK_MAPPINGS.get(framework, {}).get(control_id, {}).get("rule_ids", []))


def is_verified(framework: str, control_id: str) -> bool:
    return bool(FRAMEWORK_MAPPINGS.get(framework, {}).get(control_id, {}).get("verified", False))
