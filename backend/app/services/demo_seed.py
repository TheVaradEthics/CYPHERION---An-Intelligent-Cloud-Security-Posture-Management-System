"""Synthetic demo-data generator for POST /demo/seed.

Everything created here is labelled source="synthetic", mode="demo".
Two accounts: 123456789012 "production", 210987654321 "staging".
Regions: ap-south-1, us-east-1, eu-west-1.
~40 resources across S3/EC2/IAM/RDS/VPC/CloudTrail/KMS/Lambda with realistic
names (prod-app-bucket, ...) and realistic misconfigurations in `config`
that the demo scanner evaluates. Idempotent: re-running seed updates/
reuses existing rows instead of duplicating them.
"""
from sqlalchemy.orm import Session

from app.core.security import get_password_hash
from app.models.models import (
    AWSAccount, AWSRegion, AttackPath, CloudResource, ComplianceControl,
    ComplianceFramework, Notification, SecurityRule, User,
)
from app.services.rule_catalog import CIS_BENCHMARK_VERSION, RULE_CATALOG

DEMO_USER_EMAIL = "demo@cypherion.local"
DEMO_USER_PASSWORD = "Demo@1234"

REGIONS = [
    ("ap-south-1", "Asia Pacific (Mumbai)"),
    ("us-east-1", "US East (N. Virginia)"),
    ("eu-west-1", "Europe (Ireland)"),
]

# (service, resource_type, name, region, account_key, config, tags)
RESOURCES: list[tuple] = [
    ("S3", "AWS::S3::Bucket", "prod-app-bucket", "ap-south-1", "prod",
     {"public": True, "logging": False, "encryption": False, "versioning": True,
      "block_public_access": False, "public_policy": True, "mfa_delete": False}, {"env": "prod"}),
    ("S3", "AWS::S3::Bucket", "prod-backups-bucket", "ap-south-1", "prod",
     {"public": False, "logging": True, "encryption": True, "versioning": True,
      "block_public_access": True, "public_policy": False, "mfa_delete": True}, {"env": "prod"}),
    ("S3", "AWS::S3::Bucket", "staging-assets-bucket", "us-east-1", "staging",
     {"public": True, "logging": False, "encryption": True, "versioning": False,
      "block_public_access": False, "public_policy": False}, {"env": "staging"}),
    ("S3", "AWS::S3::Bucket", "prod-logs-bucket", "eu-west-1", "prod",
     {"public": False, "logging": False, "encryption": False, "versioning": True,
      "block_public_access": True, "public_policy": False, "mfa_delete": True}, {"env": "prod"}),
    ("S3", "AWS::S3::Bucket", "staging-uploads-bucket", "us-east-1", "staging",
     {"public": False, "logging": True, "encryption": True, "versioning": True,
      "block_public_access": True, "public_policy": False, "mfa_delete": True}, {"env": "staging"}),
    ("S3", "AWS::S3::Bucket", "prod-media-bucket", "ap-south-1", "prod",
     {"public": True, "logging": True, "encryption": False, "versioning": False,
      "block_public_access": False, "public_policy": False}, {"env": "prod"}),
    ("EC2", "AWS::EC2::Instance", "prod-web-server-1", "ap-south-1", "prod",
     {"ssh_open": True, "rdp_open": False, "ebs_encrypted": False, "instance_type": "t3.medium",
      "imdsv1": True, "public_ip": True, "iam_role": "prod-app-admin-role", "role_admin": True}, {"env": "prod", "role": "web"}),
    ("EC2", "AWS::EC2::Instance", "prod-web-server-2", "ap-south-1", "prod",
     {"ssh_open": False, "rdp_open": False, "ebs_encrypted": True, "instance_type": "t3.medium",
      "imdsv1": False, "public_ip": False}, {"env": "prod", "role": "web"}),
    ("EC2", "AWS::EC2::Instance", "prod-api-server-1", "eu-west-1", "prod",
     {"ssh_open": True, "rdp_open": False, "ebs_encrypted": True, "instance_type": "t3.large",
      "imdsv1": True, "public_ip": True}, {"env": "prod", "role": "api"}),
    ("EC2", "AWS::EC2::Instance", "staging-dev-box", "us-east-1", "staging",
     {"ssh_open": True, "rdp_open": True, "ebs_encrypted": False, "instance_type": "t2.micro",
      "all_ports_open": True, "default_sg_open": True, "imdsv1": True, "public_ip": True}, {"env": "staging"}),
    ("EC2", "AWS::EC2::Instance", "prod-worker-1", "ap-south-1", "prod",
     {"ssh_open": False, "rdp_open": False, "ebs_encrypted": False, "instance_type": "t3.large",
      "imdsv1": False, "public_ip": False}, {"env": "prod", "role": "worker"}),
    ("EC2", "AWS::EC2::Instance", "prod-windows-app-1", "eu-west-1", "prod",
     {"ssh_open": False, "rdp_open": True, "ebs_encrypted": True, "instance_type": "t3.large",
      "imdsv1": False, "public_ip": True}, {"env": "prod", "role": "windows"}),
    ("EC2", "AWS::EC2::SecurityGroup", "prod-web-sg", "ap-south-1", "prod",
     {"ssh_open": True, "rdp_open": False}, {"env": "prod"}),
    ("EC2", "AWS::EC2::SecurityGroup", "staging-open-sg", "us-east-1", "staging",
     {"ssh_open": True, "rdp_open": True}, {"env": "staging"}),
    ("EC2", "AWS::EC2::Volume", "prod-web-vol-1", "ap-south-1", "prod",
     {"ebs_encrypted": False}, {"env": "prod"}),
    ("EC2", "AWS::EC2::Volume", "prod-db-vol-1", "ap-south-1", "prod",
     {"ebs_encrypted": True}, {"env": "prod"}),
    ("IAM", "AWS::IAM::User", "deploy-bot", "ap-south-1", "prod",
     {"mfa": False, "admin_policy": True, "key_age_days": 120, "console_access": True,
      "password_no_expiry": True, "inactive_days": 10}, {"env": "prod"}),
    ("IAM", "AWS::IAM::User", "varad-admin", "ap-south-1", "prod",
     {"mfa": True, "admin_policy": True, "key_age_days": 10, "console_access": True,
      "password_no_expiry": False, "inactive_days": 1}, {"env": "prod"}),
    ("IAM", "AWS::IAM::User", "readonly-analyst", "us-east-1", "staging",
     {"mfa": False, "admin_policy": False, "key_age_days": 200, "console_access": True,
      "password_no_expiry": True, "inactive_days": 200}, {"env": "staging"}),
    ("IAM", "AWS::IAM::User", "ci-runner", "eu-west-1", "prod",
     {"mfa": False, "admin_policy": False, "key_age_days": 45, "console_access": False,
      "password_no_expiry": False, "inactive_days": 150}, {"env": "prod"}),
    ("IAM", "AWS::IAM::User", "backup-operator", "ap-south-1", "prod",
     {"mfa": True, "admin_policy": False, "key_age_days": 30, "console_access": True,
      "password_no_expiry": False, "inactive_days": 5}, {"env": "prod"}),
    ("IAM", "AWS::IAM::Role", "prod-lambda-exec-role", "ap-south-1", "prod",
     {"admin_policy": False, "broad_permissions": True, "wildcard_permissions": True}, {"env": "prod"}),
    ("IAM", "AWS::IAM::Role", "prod-app-admin-role", "ap-south-1", "prod",
     {"admin_policy": True, "broad_permissions": True, "wildcard_permissions": True}, {"env": "prod"}),
    ("RDS", "AWS::RDS::DBInstance", "prod-app-db", "ap-south-1", "prod",
     {"public": True, "encrypted": False, "engine": "postgres",
      "backup_retention_days": 0, "deletion_protection": False}, {"env": "prod"}),
    ("RDS", "AWS::RDS::DBInstance", "prod-analytics-db", "eu-west-1", "prod",
     {"public": False, "encrypted": True, "engine": "postgres",
      "backup_retention_days": 7, "deletion_protection": True}, {"env": "prod"}),
    ("RDS", "AWS::RDS::DBInstance", "staging-test-db", "us-east-1", "staging",
     {"public": True, "encrypted": True, "engine": "mysql",
      "backup_retention_days": 0, "deletion_protection": False}, {"env": "staging"}),
    ("RDS", "AWS::RDS::DBInstance", "prod-legacy-db", "ap-south-1", "prod",
     {"public": False, "encrypted": False, "engine": "mysql",
      "backup_retention_days": 7, "deletion_protection": True}, {"env": "prod"}),
    ("VPC", "AWS::EC2::VPC", "prod-vpc", "ap-south-1", "prod",
     {"flow_logs": False, "default_sg_open": True, "public_ip_auto_assign": True,
      "nacl_open": True, "s3_endpoint": False}, {"env": "prod"}),
    ("VPC", "AWS::EC2::VPC", "staging-vpc", "us-east-1", "staging",
     {"flow_logs": True, "default_sg_open": False, "public_ip_auto_assign": False,
      "nacl_open": False, "s3_endpoint": True}, {"env": "staging"}),
    ("VPC", "AWS::EC2::VPC", "prod-eu-vpc", "eu-west-1", "prod",
     {"flow_logs": False, "default_sg_open": False, "public_ip_auto_assign": False,
      "nacl_open": False, "s3_endpoint": False}, {"env": "prod"}),
    ("CloudTrail", "AWS::CloudTrail::Trail", "prod-main-trail", "ap-south-1", "prod",
     {"logging_enabled": False, "multi_region": False,
      "log_file_validation": False, "kms_encryption": False}, {"env": "prod"}),
    ("CloudTrail", "AWS::CloudTrail::Trail", "staging-trail", "us-east-1", "staging",
     {"logging_enabled": True, "multi_region": True,
      "log_file_validation": True, "kms_encryption": True}, {"env": "staging"}),
    ("CloudTrail", "AWS::CloudTrail::Trail", "prod-eu-trail", "eu-west-1", "prod",
     {"logging_enabled": False, "multi_region": True,
      "log_file_validation": False, "kms_encryption": False}, {"env": "prod"}),
    ("KMS", "AWS::KMS::Key", "prod-app-key", "ap-south-1", "prod",
     {"rotation": False, "wildcard_principal": True, "broad_decrypt": True,
      "external_account_access": True}, {"env": "prod"}),
    ("KMS", "AWS::KMS::Key", "prod-backup-key", "eu-west-1", "prod",
     {"rotation": True, "wildcard_principal": False, "broad_decrypt": False,
      "external_account_access": False}, {"env": "prod"}),
    ("KMS", "AWS::KMS::Key", "staging-key", "us-east-1", "staging",
     {"rotation": False, "wildcard_principal": False, "broad_decrypt": False,
      "external_account_access": False}, {"env": "staging"}),
    ("Lambda", "AWS::Lambda::Function", "prod-image-processor", "ap-south-1", "prod",
     {"broad_role": True, "runtime": "python3.12", "public_url": True,
      "deprecated_runtime": True, "env_secrets": True, "tracing_enabled": False}, {"env": "prod"}),
    ("Lambda", "AWS::Lambda::Function", "prod-email-sender", "eu-west-1", "prod",
     {"broad_role": False, "runtime": "python3.12", "public_url": False,
      "deprecated_runtime": False, "env_secrets": False, "tracing_enabled": True}, {"env": "prod"}),
    ("Lambda", "AWS::Lambda::Function", "staging-webhook-handler", "us-east-1", "staging",
     {"broad_role": True, "runtime": "nodejs20.x", "public_url": True,
      "deprecated_runtime": False, "env_secrets": False, "tracing_enabled": False}, {"env": "staging"}),
    ("S3", "AWS::S3::Bucket", "prod-archive-bucket", "eu-west-1", "prod",
     {"public": False, "logging": True, "encryption": True, "versioning": True}, {"env": "prod"}),
    ("EC2", "AWS::EC2::Instance", "staging-bastion", "us-east-1", "staging",
     {"ssh_open": False, "rdp_open": False, "ebs_encrypted": True, "instance_type": "t2.micro"}, {"env": "staging"}),
]

FRAMEWORKS = [
    ("CIS", "CIS AWS Foundations Benchmark v1.5.0", "CIS AWS Foundations Benchmark controls"),
    ("NIST", "NIST CSF 2.0", "NIST Cybersecurity Framework controls"),
    ("ISO27001", "ISO/IEC 27001:2022", "ISO 27001 Annex A controls"),
]

CONTROLS = [
    # (framework, control_id, title, severity, rule_id)
    ("CIS", "2.1.1", "Ensure S3 buckets are not publicly accessible", "critical", "CYP-S3-001"),
    ("CIS", "2.1.3", "Ensure S3 bucket server access logging is enabled", "medium", "CYP-S3-002"),
    ("CIS", "2.2.1", "Ensure EBS volumes are encrypted", "high", "CYP-EC2-003"),
    ("CIS", "2.3.1", "Ensure RDS instances are not publicly accessible", "critical", "CYP-RDS-001"),
    ("CIS", "2.3.2", "Ensure RDS storage is encrypted", "high", "CYP-RDS-002"),
    ("CIS", "3.1", "Ensure CloudTrail is enabled in all regions", "critical", "CYP-CT-001"),
    ("CIS", "4.1", "Ensure no security groups allow ingress from 0.0.0.0/0 to port 22", "critical", "CYP-EC2-001"),
    ("CIS", "4.2", "Ensure no security groups allow ingress from 0.0.0.0/0 to port 3389", "critical", "CYP-EC2-002"),
    ("CIS", "1.10", "Ensure MFA is enabled for all IAM users with console access", "high", "CYP-IAM-001"),
    ("CIS", "1.16", "Ensure IAM policies do not allow full administrative privileges", "high", "CYP-IAM-002"),
    ("NIST", "PR.AC-1", "Identities and credentials are managed for authorized users", "high", "CYP-IAM-001"),
    ("NIST", "PR.AC-4", "Access permissions are managed with least privilege", "high", "CYP-IAM-002"),
    ("NIST", "DE.CM-1", "Networks and network services are monitored", "medium", "CYP-VPC-001"),
    ("NIST", "PR.DS-1", "Data at rest is protected", "high", "CYP-RDS-002"),
    ("NIST", "ID.RA-1", "Vulnerabilities in the environment are identified and documented", "high", "CYP-S3-005"),
    ("NIST", "RS.AN-1", "Notifications from detection systems are investigated", "medium", "CYP-CT-002"),
    ("NIST", "ID.AM-1", "Devices and systems are inventoried", "low", "CYP-EC2-007"),
    ("ISO27001", "A.5.15", "Access control — access to information restricted", "high", "CYP-S3-001"),
    ("ISO27001", "A.8.15", "Logging — logs are recorded and protected", "medium", "CYP-CT-001"),
    ("ISO27001", "A.8.24", "Cryptography — use of cryptography", "high", "CYP-KMS-001"),
    ("ISO27001", "A.8.2", "Privileged access rights restricted", "high", "CYP-IAM-002"),
    ("ISO27001", "A.9.2", "User access provisioning and privileged access management", "high", "CYP-IAM-006"),
    ("ISO27001", "A.12.4", "Logging and monitoring of events", "medium", "CYP-CT-003"),
    ("ISO27001", "A.13.1", "Network security management", "medium", "CYP-VPC-004"),
    ("ISO27001", "A.18.1", "Compliance with legal and contractual requirements", "medium", "CYP-KMS-001"),
]


def _resource_arn(service: str, region: str, account_no: str, name: str, rtype: str = "") -> str:
    if service == "S3":
        return f"arn:aws:s3:::{name}"
    if service == "IAM":
        if rtype.endswith("::Role"):
            return f"arn:aws:iam::{account_no}:role/{name}"
        return f"arn:aws:iam::{account_no}:user/{name}"
    return f"arn:aws:{service.lower()}::{account_no}:{name}"


def seed_demo_data(db: Session) -> dict:
    """Idempotent seed. Returns counts of what exists after seeding.

    Re-seeding regenerates the demo dataset, so scan-derived demo attack
    paths are cleared first: they were built from the previous seed's
    findings and would be stale against the regenerated resources.
    (Seeding alone never creates attack paths — only a scan does.)
    """
    # Scan-derived artefacts of the previous seed generation are stale now.
    db.query(AttackPath).filter(AttackPath.mode == "demo").delete(synchronize_session=False)
    db.flush()
    # Demo user
    user = db.query(User).filter(User.email == DEMO_USER_EMAIL).first()
    if not user:
        user = User(email=DEMO_USER_EMAIL, hashed_password=get_password_hash(DEMO_USER_PASSWORD),
                    full_name="Demo User", role="admin", is_active=True)
        db.add(user)
        db.flush()

    # Regions
    for code, name in REGIONS:
        if not db.query(AWSRegion).filter(AWSRegion.code == code).first():
            db.add(AWSRegion(code=code, name=name, enabled=True))
    db.flush()

    # Accounts
    accounts = {}
    for acct_no, name in (("123456789012", "production"), ("210987654321", "staging")):
        acct = db.query(AWSAccount).filter(AWSAccount.account_id == acct_no).first()
        if not acct:
            acct = AWSAccount(account_id=acct_no, name=name, mode="demo",
                              status="verified", source="synthetic",
                              role_arn=f"arn:aws:iam::{acct_no}:role/CypherionDemoReadOnly")
            db.add(acct)
            db.flush()
        accounts["prod" if acct_no == "123456789012" else "staging"] = acct
    db.flush()

    # Rules from catalogue
    for rule in RULE_CATALOG:
        existing = db.query(SecurityRule).filter(SecurityRule.rule_id == rule["rule_id"]).first()
        data = dict(rule)
        data.pop("check", None)
        data.pop("cis_note", None)  # documentation-only; not a model column
        data["cis_benchmark_version"] = CIS_BENCHMARK_VERSION
        if existing:
            for k, v in data.items():
                setattr(existing, k, v)
        else:
            db.add(SecurityRule(**data))
    db.flush()

    # Resources
    for service, rtype, name, region, acct_key, config, tags in RESOURCES:
        acct = accounts[acct_key]
        arn = _resource_arn(service, region, acct.account_id, name, rtype)
        existing = db.query(CloudResource).filter(
            CloudResource.account_id == acct.id, CloudResource.resource_id == arn).first()
        if existing:
            existing.config, existing.tags, existing.name = config, tags, name
        else:
            db.add(CloudResource(account_id=acct.id, region=region, service=service,
                                 resource_type=rtype, resource_id=arn, name=name,
                                 config=config, tags=tags, source="synthetic", mode="demo"))
    db.flush()

    # Frameworks + controls
    fw_map = {}
    for name, version, desc in FRAMEWORKS:
        fw = db.query(ComplianceFramework).filter(ComplianceFramework.name == name).first()
        if not fw:
            fw = ComplianceFramework(name=name, version=version, description=desc)
            db.add(fw)
            db.flush()
        fw_map[name] = fw
    for fw_name, control_id, title, severity, rule_id in CONTROLS:
        fw = fw_map[fw_name]
        existing = db.query(ComplianceControl).filter(
            ComplianceControl.framework_id == fw.id,
            ComplianceControl.control_id == control_id).first()
        if not existing:
            db.add(ComplianceControl(framework_id=fw.id, control_id=control_id, title=title,
                                     description=title, status="non_compliant", severity=severity,
                                     rule_id=rule_id, source="synthetic", mode="demo"))
    db.flush()

    # If findings already exist (re-seed after scans), derive control status
    # from open demo findings for rules that have been evaluated; unevaluated
    # controls keep their seeded status. (The demo scanner refreshes this
    # after every scan; this covers the re-seed path.)
    try:
        from app.models.models import ScanResult, SecurityFinding
        evaluated = {row[0] for row in db.query(ScanResult.rule_id).join(
            ScanJob, ScanResult.scan_job_id == ScanJob.id).filter(
            ScanJob.mode == "demo").distinct()}
        open_rule_ids = {row[0] for row in db.query(SecurityFinding.rule_id).filter(
            SecurityFinding.mode == "demo", SecurityFinding.status == "open").distinct()}
        for control in db.query(ComplianceControl).filter(
                ComplianceControl.rule_id.in_(evaluated)).all():
            control.status = "non_compliant" if control.rule_id in open_rule_ids else "compliant"
        db.flush()
    except Exception:
        pass

    # Notifications (only add if none exist for demo user)
    if db.query(Notification).filter(Notification.user_id == user.id).count() == 0:
        for title, msg, sev in [
            ("Demo scan ready", "Demo data seeded. Run a demo scan to generate findings.", "info"),
            ("3 critical findings expected", "The seeded production account has public S3 buckets and open SSH.", "critical"),
            ("Welcome to CYPHERION", "This is a demo environment — all data is synthetic.", "info"),
        ]:
            db.add(Notification(user_id=user.id, title=title, message=msg, severity=sev,
                                source="synthetic", mode="demo"))
    db.commit()
    return {
        "users": db.query(User).count(),
        "accounts": db.query(AWSAccount).filter(AWSAccount.mode == "demo").count(),
        "resources": db.query(CloudResource).filter(CloudResource.mode == "demo").count(),
        "rules": db.query(SecurityRule).count(),
        "controls": db.query(ComplianceControl).count(),
    }


def reset_demo_data(db: Session) -> dict:
    """Delete ONLY demo-mode data. Live accounts/findings are never touched."""
    from app.models.models import (
        AttackPath, GeneratedReport, RemediationAction, RiskAssessment,
        ScanJob, ScanResult, ScanSchedule, SecurityFinding,
    )
    counts = {}
    # Findings / assessments / remediation for demo findings
    demo_finding_ids = [f.id for f in db.query(SecurityFinding.id).filter(SecurityFinding.mode == "demo")]
    counts["findings"] = len(demo_finding_ids)
    if demo_finding_ids:
        db.query(RiskAssessment).filter(RiskAssessment.finding_id.in_(demo_finding_ids)).delete(synchronize_session=False)
        db.query(RemediationAction).filter(RemediationAction.finding_id.in_(demo_finding_ids)).delete(synchronize_session=False)
        db.query(SecurityFinding).filter(SecurityFinding.id.in_(demo_finding_ids)).delete(synchronize_session=False)
    demo_scan_ids = [s.id for s in db.query(ScanJob.id).filter(ScanJob.mode == "demo")]
    if demo_scan_ids:
        db.query(ScanResult).filter(ScanResult.scan_job_id.in_(demo_scan_ids)).delete(synchronize_session=False)
    counts["scan_jobs"] = db.query(ScanJob).filter(ScanJob.mode == "demo").delete(synchronize_session=False)
    counts["attack_paths"] = db.query(AttackPath).filter(AttackPath.mode == "demo").delete(synchronize_session=False)
    counts["schedules"] = db.query(ScanSchedule).filter(ScanSchedule.mode == "demo").delete(synchronize_session=False)
    counts["reports"] = db.query(GeneratedReport).filter(GeneratedReport.mode == "demo").delete(synchronize_session=False)
    counts["resources"] = db.query(CloudResource).filter(CloudResource.mode == "demo").delete(synchronize_session=False)
    counts["accounts"] = db.query(AWSAccount).filter(AWSAccount.mode == "demo").delete(synchronize_session=False)
    counts["notifications"] = db.query(Notification).filter(Notification.mode == "demo").delete(synchronize_session=False)
    counts["controls"] = db.query(ComplianceControl).filter(ComplianceControl.mode == "demo").delete(synchronize_session=False)
    # Demo user + demo rules are also demo-only artefacts
    demo_user = db.query(User).filter(User.email == DEMO_USER_EMAIL).first()
    if demo_user:
        db.query(Notification).filter(Notification.user_id == demo_user.id).delete(synchronize_session=False)
        db.delete(demo_user)
        counts["demo_user"] = 1
    else:
        counts["demo_user"] = 0
    db.commit()
    return counts
