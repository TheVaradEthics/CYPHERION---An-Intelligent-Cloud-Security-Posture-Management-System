"""Live RDS scanner (boto3 only). Rules CYP-RDS-001..004."""
from __future__ import annotations

from botocore.exceptions import ClientError

from app.scanners.base import error_record, make_finding, paginate, rules_for


def scan(client, region: str, rules: list[dict]) -> dict:
    r = rules_for(rules, "RDS")
    findings, errors, unscanned = [], [], []

    def emit(rule_id, resource_id, name, evidence):
        if rule_id in r:
            findings.append(make_finding(
                r[rule_id], resource_id, name, "AWS::RDS::DBInstance", region, evidence))

    try:
        instances = list(paginate(client, "describe_db_instances", "DBInstances"))
    except ClientError as exc:
        errors.append(error_record("RDS", region, exc))
        return {"findings": findings, "errors": errors, "unscanned": ["rds:instances"]}
    except Exception as exc:
        errors.append(error_record("RDS", region, exc))
        return {"findings": findings, "errors": errors, "unscanned": ["rds:instances"]}

    for db in instances:
        arn = db.get("DBInstanceArn") or db["DBInstanceIdentifier"]
        name = db["DBInstanceIdentifier"]
        if db.get("PubliclyAccessible"):
            emit("CYP-RDS-001", arn, name, {"publicly_accessible": True})
        if not db.get("StorageEncrypted"):
            emit("CYP-RDS-002", arn, name, {"storage_encrypted": False})
        if db.get("BackupRetentionPeriod", 0) == 0:
            emit("CYP-RDS-003", arn, name, {"backup_retention_period": 0})
        if not db.get("DeletionProtection"):
            emit("CYP-RDS-004", arn, name, {"deletion_protection": False})

    return {"findings": findings, "errors": errors, "unscanned": unscanned}
