"""Deterministic synthetic demo scanner.

Evaluates seeded synthetic CloudResource rows against RULE_CATALOG.
Every check is a pure function of the resource's stored `config` dict, so
the same seed always produces the same findings. Writes SecurityFinding +
RiskAssessment + ScanResult rows and updates the ScanJob. NOTHING here
touches real AWS — all findings are source="synthetic", mode="demo".
"""
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.models.models import (
    CloudResource, ComplianceControl, RiskAssessment, ScanJob, ScanResult, SecurityFinding,
)
from app.risk_engine.scoring import explain_finding
from app.services.risk import finding_risk_score
from app.services.rule_catalog import RULE_CATALOG


def _cfg(resource: CloudResource) -> dict:
    return resource.config or {}


# check name -> predicate over (resource, config)
CHECKS = {
    "s3_public": lambda r, c: r.service == "S3" and c.get("public") is True,
    "s3_logging_missing": lambda r, c: r.service == "S3" and c.get("logging") is False,
    "s3_unencrypted": lambda r, c: r.service == "S3" and c.get("encryption") is False,
    "ssh_open": lambda r, c: r.service == "EC2" and c.get("ssh_open") is True,
    "rdp_open": lambda r, c: r.service == "EC2" and c.get("rdp_open") is True,
    "ebs_unencrypted": lambda r, c: r.service == "EC2" and c.get("ebs_encrypted") is False,
    "iam_no_mfa": lambda r, c: r.service == "IAM" and c.get("console_access") is True and c.get("mfa") is False,
    "iam_admin_policy": lambda r, c: r.service == "IAM" and c.get("admin_policy") is True,
    "iam_old_key": lambda r, c: r.service == "IAM" and isinstance(c.get("key_age_days"), int) and c["key_age_days"] > 90,
    "cloudtrail_disabled": lambda r, c: r.service == "CloudTrail" and c.get("logging_enabled") is False,
    "rds_public": lambda r, c: r.service == "RDS" and c.get("public") is True,
    "rds_unencrypted": lambda r, c: r.service == "RDS" and c.get("encrypted") is False,
    "vpc_no_flow_logs": lambda r, c: r.service == "VPC" and c.get("flow_logs") is False,
    "kms_no_rotation": lambda r, c: r.service == "KMS" and c.get("rotation") is False,
    "lambda_broad_role": lambda r, c: r.service == "Lambda" and c.get("broad_role") is True,
    # --- extended catalogue (42 rules) ---
    "s3_versioning_disabled": lambda r, c: r.service == "S3" and c.get("versioning") is False,
    "s3_no_block_public_access": lambda r, c: r.service == "S3" and c.get("block_public_access") is False,
    "s3_public_policy": lambda r, c: r.service == "S3" and c.get("public_policy") is True,
    "s3_mfa_delete_disabled": lambda r, c: r.service == "S3" and c.get("versioning") is True and c.get("mfa_delete") is False,
    "sg_all_open": lambda r, c: r.service == "EC2" and c.get("all_ports_open") is True,
    "ec2_imdsv1": lambda r, c: r.service == "EC2" and c.get("imdsv1") is True,
    "ec2_default_sg_open": lambda r, c: r.service == "EC2" and c.get("default_sg_open") is True,
    "ec2_public_ip": lambda r, c: r.service == "EC2" and c.get("public_ip") is True,
    "iam_password_no_expiry": lambda r, c: r.service == "IAM" and c.get("password_no_expiry") is True,
    "iam_inactive_user": lambda r, c: r.service == "IAM" and isinstance(c.get("inactive_days"), int) and c["inactive_days"] > 90,
    "iam_wildcard_role": lambda r, c: r.service == "IAM" and c.get("wildcard_permissions") is True,
    "rds_no_backups": lambda r, c: r.service == "RDS" and c.get("backup_retention_days") == 0,
    "rds_no_deletion_protection": lambda r, c: r.service == "RDS" and c.get("deletion_protection") is False,
    "vpc_default_sg_open": lambda r, c: r.service == "VPC" and c.get("default_sg_open") is True,
    "vpc_subnet_public_ip": lambda r, c: r.service == "VPC" and c.get("public_ip_auto_assign") is True,
    "vpc_nacl_open": lambda r, c: r.service == "VPC" and c.get("nacl_open") is True,
    "vpc_no_s3_endpoint": lambda r, c: r.service == "VPC" and c.get("s3_endpoint") is False,
    "ct_no_log_validation": lambda r, c: r.service == "CloudTrail" and c.get("log_file_validation") is False,
    "ct_not_multi_region": lambda r, c: r.service == "CloudTrail" and c.get("multi_region") is False,
    "ct_no_kms_encryption": lambda r, c: r.service == "CloudTrail" and c.get("kms_encryption") is False,
    "kms_wildcard_principal": lambda r, c: r.service == "KMS" and c.get("wildcard_principal") is True,
    "kms_broad_decrypt": lambda r, c: r.service == "KMS" and c.get("broad_decrypt") is True,
    "kms_external_account": lambda r, c: r.service == "KMS" and c.get("external_account_access") is True,
    "lambda_public_url": lambda r, c: r.service == "Lambda" and c.get("public_url") is True,
    "lambda_deprecated_runtime": lambda r, c: r.service == "Lambda" and c.get("deprecated_runtime") is True,
    "lambda_env_secrets": lambda r, c: r.service == "Lambda" and c.get("env_secrets") is True,
    "lambda_no_tracing": lambda r, c: r.service == "Lambda" and c.get("tracing_enabled") is False,
}


def run_demo_scan(db: Session, scan_job: ScanJob) -> ScanJob:
    """Run the deterministic demo scan for a demo-mode ScanJob (synchronous)."""
    scan_job.status = "running"
    scan_job.started_at = datetime.now(timezone.utc)
    db.commit()

    # Remove findings from any previous run of this job (re-runs stay deterministic)
    db.query(SecurityFinding).filter(SecurityFinding.scan_job_id == scan_job.id).delete(synchronize_session=False)
    db.query(ScanResult).filter(ScanResult.scan_job_id == scan_job.id).delete(synchronize_session=False)

    resources = db.query(CloudResource).filter(
        CloudResource.account_id == scan_job.account_id,
        CloudResource.mode == "demo",
    )
    if scan_job.regions:
        resources = resources.filter(CloudResource.region.in_(scan_job.regions))
    resources = resources.all()

    findings_created = 0
    for resource in resources:
        cfg = _cfg(resource)
        for rule in RULE_CATALOG:
            check = CHECKS.get(rule["check"])
            if check is None:
                continue
            passed = not check(resource, cfg)
            db.add(ScanResult(
                scan_job_id=scan_job.id, rule_id=rule["rule_id"],
                resource_id=resource.id, passed=passed,
                details={"resource": resource.name, "config": cfg},
            ))
            if passed:
                continue
            finding = SecurityFinding(
                scan_job_id=scan_job.id, resource_id=resource.id,
                account_id=scan_job.account_id, rule_id=rule["rule_id"],
                title=f"{rule['name']} — {resource.name}",
                service=rule["service"], severity=rule["severity"],
                risk_score=finding_risk_score(rule["severity"]),
                status="open",
                evidence={"resource_id": resource.resource_id, "resource_name": resource.name,
                          "region": resource.region, "config": cfg},
                cis_control=rule.get("cis_control"),
                cis_benchmark_version=rule.get("cis_benchmark_version", "CIS AWS Foundations Benchmark v1.5.0"),
                cis_verified=bool(rule.get("cis_verified")),
                description=rule["description"],
                remediation=rule["remediation"],
                source="synthetic", mode="demo",
            )
            db.add(finding)
            db.flush()
            explanation = explain_finding(
                {"rule_id": rule["rule_id"], "service": rule["service"],
                 "severity": rule["severity"], "evidence": finding.evidence}, resource)
            db.add(RiskAssessment(
                finding_id=finding.id, resource_id=resource.id,
                score=finding.risk_score, severity=rule["severity"],
                factors=explanation["factors"],
                mode="demo",
            ))
            findings_created += 1

    # Compliance control status, derived from open demo findings for rules
    # this scan actually evaluated (unevaluated controls keep their status).
    db.flush()
    evaluated = {row[0] for row in db.query(ScanResult.rule_id).filter(
        ScanResult.scan_job_id == scan_job.id).distinct()}
    open_rule_ids = {row[0] for row in db.query(SecurityFinding.rule_id).filter(
        SecurityFinding.mode == "demo", SecurityFinding.status == "open").distinct()}
    for control in db.query(ComplianceControl).filter(
            ComplianceControl.rule_id.in_(evaluated)).all():
        control.status = "non_compliant" if control.rule_id in open_rule_ids else "compliant"

    # Attack paths, built only from this scan's stored findings/resources.
    from app.attack_paths.builder import build_attack_paths
    build_attack_paths(db, scan_job.id)

    scan_job.status = "completed"
    scan_job.finished_at = datetime.now(timezone.utc)
    scan_job.findings_count = findings_created
    scan_job.message = f"Demo scan completed (synthetic data): {findings_created} findings across {len(resources)} resources."
    db.commit()
    return scan_job
