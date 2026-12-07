"""Live CloudTrail scanner (boto3 only). Rules CYP-CT-001..004.

- No trail logging in the region -> 001 (account-level finding)
- Log file validation off -> 002; not multi-region -> 003; no KMS key -> 004
"""
from __future__ import annotations

from botocore.exceptions import ClientError

from app.scanners.base import error_record, make_finding, rules_for


def scan(client, region: str, rules: list[dict]) -> dict:
    r = rules_for(rules, "CloudTrail")
    findings, errors, unscanned = [], [], []

    def emit(rule_id, resource_id, name, evidence):
        if rule_id in r:
            findings.append(make_finding(
                r[rule_id], resource_id, name, "AWS::CloudTrail::Trail", region, evidence))

    try:
        trails = client.describe_trails().get("trailList", [])
    except ClientError as exc:
        errors.append(error_record("CloudTrail", region, exc))
        return {"findings": findings, "errors": errors, "unscanned": ["cloudtrail:trails"]}
    except Exception as exc:
        errors.append(error_record("CloudTrail", region, exc))
        return {"findings": findings, "errors": errors, "unscanned": ["cloudtrail:trails"]}

    if not trails:
        emit("CYP-CT-001", f"cloudtrail:{region}", "cloudtrail", {"trails": 0})
        return {"findings": findings, "errors": errors, "unscanned": unscanned}

    any_logging = False
    for trail in trails:
        name = trail.get("Name", "unknown")
        arn = trail.get("TrailARN", name)
        try:
            status = client.get_trail_status(Name=trail.get("TrailARN") or name)
            logging = bool(status.get("IsLogging"))
        except ClientError as exc:
            errors.append(error_record("CloudTrail", region, exc, name))
            unscanned.append(f"cloudtrail:{name}:status")
            logging = False
        any_logging = any_logging or logging
        if not trail.get("LogFileValidationEnabled"):
            emit("CYP-CT-002", arn, name, {"log_file_validation": False})
        if not trail.get("IsMultiRegionTrail"):
            emit("CYP-CT-003", arn, name, {"multi_region": False})
        if not trail.get("KmsKeyId"):
            emit("CYP-CT-004", arn, name, {"kms_key": None})

    if not any_logging:
        emit("CYP-CT-001", f"cloudtrail:{region}", "cloudtrail",
             {"trails": len(trails), "logging": False})

    return {"findings": findings, "errors": errors, "unscanned": unscanned}
