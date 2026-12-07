"""Rule catalogue tests: 40+ rules, valid shape, CIS honesty, MITRE honesty."""
from app.rules import RULE_CATALOG, get_rule
from app.services.rule_catalog import CIS_BENCHMARK_VERSION

ALLOWED_CIS_VERIFIED = {
    "CYP-S3-001": "2.1.1", "CYP-S3-002": "2.1.3", "CYP-EC2-003": "2.2.1",
    "CYP-RDS-001": "2.3.1", "CYP-RDS-002": "2.3.2", "CYP-CT-001": "3.1",
    "CYP-EC2-001": "4.1", "CYP-EC2-002": "4.2",
    "CYP-IAM-001": "1.10", "CYP-IAM-002": "1.16",
}
ALLOWED_MITRE = {"T1078", "T1078.004", "T1110", "T1526", "T1530", "T1552", "T1580"}
VALID_SEVERITIES = {"critical", "high", "medium", "low"}
MIN_PER_SERVICE = {"S3": 6, "EC2": 6, "IAM": 6, "RDS": 4, "VPC": 5,
                   "CloudTrail": 4, "KMS": 4, "Lambda": 5}

ORIGINAL_15 = {
    "CYP-S3-001": "S3 bucket publicly accessible",
    "CYP-S3-002": "S3 bucket server access logging disabled",
    "CYP-S3-003": "S3 bucket encryption at rest disabled",
    "CYP-EC2-001": "Security group allows SSH from 0.0.0.0/0",
    "CYP-EC2-002": "Security group allows RDP from 0.0.0.0/0",
    "CYP-EC2-003": "EBS volume not encrypted",
    "CYP-IAM-001": "IAM user without MFA enabled",
    "CYP-IAM-002": "IAM user with AdministratorAccess policy",
    "CYP-IAM-003": "IAM access key older than 90 days",
    "CYP-CT-001": "CloudTrail not enabled / logging disabled",
    "CYP-RDS-001": "RDS instance publicly accessible",
    "CYP-RDS-002": "RDS storage not encrypted",
    "CYP-VPC-001": "VPC flow logs not enabled",
    "CYP-KMS-001": "KMS key rotation disabled",
    "CYP-LAMBDA-001": "Lambda function with overly broad execution role",
}


def test_at_least_40_rules_with_per_service_minimums():
    assert len(RULE_CATALOG) >= 40
    counts: dict[str, int] = {}
    for rule in RULE_CATALOG:
        counts[rule["service"]] = counts.get(rule["service"], 0) + 1
    for service, minimum in MIN_PER_SERVICE.items():
        assert counts.get(service, 0) >= minimum, f"{service}: {counts.get(service, 0)} < {minimum}"


def test_rule_ids_unique_and_shape():
    ids = [r["rule_id"] for r in RULE_CATALOG]
    assert len(ids) == len(set(ids))
    for rule in RULE_CATALOG:
        assert rule["rule_id"].startswith("CYP-")
        assert rule["name"] and rule["description"]
        assert rule["severity"] in VALID_SEVERITIES
        assert rule["service"] in MIN_PER_SERVICE
        assert rule["cis_benchmark_version"] == CIS_BENCHMARK_VERSION
        assert "check" in rule and rule["check"]
        assert "mitre_techniques" in rule


def test_original_15_rules_unchanged():
    for rule_id, name in ORIGINAL_15.items():
        rule = get_rule(rule_id)
        assert rule is not None, f"missing original rule {rule_id}"
        assert rule["name"] == name


def test_remediation_non_empty_for_every_rule():
    for rule in RULE_CATALOG:
        rem = rule["remediation"]
        assert rem.get("steps"), f"{rule['rule_id']}: empty steps"
        assert rem.get("cli_commands"), f"{rule['rule_id']}: no CLI command"
        assert "terraform" in rem, f"{rule['rule_id']}: no terraform key"


def test_cis_honesty():
    for rule in RULE_CATALOG:
        if rule.get("cis_verified"):
            assert rule["rule_id"] in ALLOWED_CIS_VERIFIED, f"{rule['rule_id']} must not be cis_verified"
            assert rule["cis_control"] == ALLOWED_CIS_VERIFIED[rule["rule_id"]]
        else:
            assert rule.get("cis_control") is None, f"{rule['rule_id']}: unverified rule must have cis_control=None"
            assert rule.get("cis_note") == "mapping to be verified against CIS AWS Foundations Benchmark v1.5.0"
    verified = {r["rule_id"] for r in RULE_CATALOG if r.get("cis_verified")}
    assert verified == set(ALLOWED_CIS_VERIFIED)


def test_mitre_techniques_only_known_ids():
    for rule in RULE_CATALOG:
        for tech in rule.get("mitre_techniques", []):
            assert tech in ALLOWED_MITRE, f"{rule['rule_id']}: unknown MITRE id {tech}"
