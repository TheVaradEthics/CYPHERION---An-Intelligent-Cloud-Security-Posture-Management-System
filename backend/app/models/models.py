"""All CYPHERION tables as SQLAlchemy 2.x models.

Conventions: integer PKs, created_at/updated_at timestamps on every table,
indexes on the columns the list endpoints filter on, uniqueness where the
domain requires it. `source` is "synthetic"|"aws" and `mode` is "demo"|"live"
on the tables that carry synthetic data, so demo data is always labelled.
"""
from datetime import datetime, timezone

from sqlalchemy import (
    JSON, Boolean, Column, DateTime, Float, ForeignKey, Index, Integer,
    String, Text, UniqueConstraint,
)
from sqlalchemy.orm import relationship

from app.database.base import Base


def _now():
    return datetime.now(timezone.utc)


class TimestampMixin:
    created_at = Column(DateTime(timezone=True), default=_now, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=_now, onupdate=_now, nullable=False)


class User(Base, TimestampMixin):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    email = Column(String(255), unique=True, index=True, nullable=False)
    hashed_password = Column(String(255), nullable=False)
    full_name = Column(String(255), nullable=True)
    role = Column(String(20), default="viewer", nullable=False, index=True)  # admin|analyst|viewer
    is_active = Column(Boolean, default=True, nullable=False)

    audit_logs = relationship("AuditLog", back_populates="user")


class AWSAccount(Base, TimestampMixin):
    __tablename__ = "aws_accounts"
    id = Column(Integer, primary_key=True, index=True)
    account_id = Column(String(20), unique=True, index=True, nullable=False)  # 12-digit AWS id
    name = Column(String(255), nullable=False)
    role_arn = Column(String(512), nullable=True)
    external_id = Column(String(255), nullable=True)
    mode = Column(String(10), default="live", nullable=False, index=True)  # demo|live
    status = Column(String(30), default="pending_verification", nullable=False, index=True)
    source = Column(String(20), default="aws", nullable=False)

    resources = relationship("CloudResource", back_populates="account", cascade="all, delete-orphan")
    scan_jobs = relationship("ScanJob", back_populates="account", cascade="all, delete-orphan")


class AWSRegion(Base, TimestampMixin):
    __tablename__ = "aws_regions"
    id = Column(Integer, primary_key=True, index=True)
    code = Column(String(30), unique=True, index=True, nullable=False)  # e.g. ap-south-1
    name = Column(String(255), nullable=False)
    enabled = Column(Boolean, default=True, nullable=False)


class CloudResource(Base, TimestampMixin):
    __tablename__ = "cloud_resources"
    id = Column(Integer, primary_key=True, index=True)
    account_id = Column(Integer, ForeignKey("aws_accounts.id"), nullable=False, index=True)
    region = Column(String(30), nullable=False, index=True)
    service = Column(String(50), nullable=False, index=True)  # S3|EC2|IAM|RDS|VPC|CloudTrail|KMS|Lambda
    resource_type = Column(String(100), nullable=False)
    resource_id = Column(String(512), nullable=False, index=True)  # ARN or provider id
    name = Column(String(255), nullable=False, index=True)
    config = Column(JSON, default=dict, nullable=False)  # raw-ish config snapshot driving rules
    tags = Column(JSON, default=dict, nullable=False)
    source = Column(String(20), default="aws", nullable=False, index=True)
    mode = Column(String(10), default="live", nullable=False, index=True)

    account = relationship("AWSAccount", back_populates="resources")
    findings = relationship("SecurityFinding", back_populates="resource")

    __table_args__ = (UniqueConstraint("account_id", "resource_id", name="uq_resource_account_arn"),)


class SecurityRule(Base, TimestampMixin):
    __tablename__ = "security_rules"
    id = Column(Integer, primary_key=True, index=True)
    rule_id = Column(String(50), unique=True, index=True, nullable=False)  # e.g. CYP-S3-001
    name = Column(String(255), nullable=False)
    service = Column(String(50), nullable=False, index=True)
    severity = Column(String(20), nullable=False, index=True)  # critical|high|medium|low
    description = Column(Text, nullable=True)
    cis_control = Column(String(20), nullable=True)
    cis_benchmark_version = Column(String(100), default="CIS AWS Foundations Benchmark v1.5.0")
    cis_verified = Column(Boolean, default=False, nullable=False)
    remediation = Column(JSON, default=dict, nullable=False)  # {steps, cli_commands, terraform}
    mitre_techniques = Column(JSON, default=list, nullable=False)
    enabled = Column(Boolean, default=True, nullable=False)


class ScanJob(Base, TimestampMixin):
    __tablename__ = "scan_jobs"
    id = Column(Integer, primary_key=True, index=True)
    account_id = Column(Integer, ForeignKey("aws_accounts.id"), nullable=False, index=True)
    regions = Column(JSON, default=list, nullable=False)
    status = Column(String(30), default="queued", nullable=False, index=True)  # queued|running|completed|failed
    mode = Column(String(10), default="demo", nullable=False, index=True)
    source = Column(String(20), default="synthetic", nullable=False)
    started_at = Column(DateTime(timezone=True), nullable=True)
    finished_at = Column(DateTime(timezone=True), nullable=True)
    findings_count = Column(Integer, default=0, nullable=False)
    message = Column(Text, nullable=True)

    account = relationship("AWSAccount", back_populates="scan_jobs")
    results = relationship("ScanResult", back_populates="scan_job", cascade="all, delete-orphan")
    findings = relationship("SecurityFinding", back_populates="scan_job")


class ScanResult(Base, TimestampMixin):
    __tablename__ = "scan_results"
    id = Column(Integer, primary_key=True, index=True)
    scan_job_id = Column(Integer, ForeignKey("scan_jobs.id"), nullable=False, index=True)
    rule_id = Column(String(50), nullable=False, index=True)
    resource_id = Column(Integer, ForeignKey("cloud_resources.id"), nullable=True)
    passed = Column(Boolean, nullable=False)
    details = Column(JSON, default=dict, nullable=False)

    scan_job = relationship("ScanJob", back_populates="results")


class SecurityFinding(Base, TimestampMixin):
    __tablename__ = "security_findings"
    id = Column(Integer, primary_key=True, index=True)
    scan_job_id = Column(Integer, ForeignKey("scan_jobs.id"), nullable=True, index=True)
    resource_id = Column(Integer, ForeignKey("cloud_resources.id"), nullable=True, index=True)
    account_id = Column(Integer, ForeignKey("aws_accounts.id"), nullable=True, index=True)
    rule_id = Column(String(50), nullable=False, index=True)
    title = Column(String(500), nullable=False)
    service = Column(String(50), nullable=False, index=True)
    severity = Column(String(20), nullable=False, index=True)  # critical|high|medium|low
    risk_score = Column(Float, default=0.0, nullable=False)
    status = Column(String(20), default="open", nullable=False, index=True)  # open|acknowledged|resolved|false_positive
    evidence = Column(JSON, default=dict, nullable=False)
    cis_control = Column(String(20), nullable=True)
    cis_benchmark_version = Column(String(100), default="CIS AWS Foundations Benchmark v1.5.0")
    cis_verified = Column(Boolean, default=False, nullable=False)
    description = Column(Text, nullable=True)
    remediation = Column(JSON, default=dict, nullable=False)  # {steps, cli_commands, terraform}
    source = Column(String(20), default="synthetic", nullable=False, index=True)  # synthetic|aws
    mode = Column(String(10), default="demo", nullable=False, index=True)  # demo|live

    scan_job = relationship("ScanJob", back_populates="findings")
    resource = relationship("CloudResource", back_populates="findings")
    risk_assessments = relationship("RiskAssessment", back_populates="finding", cascade="all, delete-orphan")
    remediation_actions = relationship("RemediationAction", back_populates="finding", cascade="all, delete-orphan")

    @property
    def mitre_techniques(self) -> list[str]:
        from app.services.rule_catalog import RULE_CATALOG
        for r in RULE_CATALOG:
            if r.get("rule_id") == self.rule_id:
                return list(r.get("mitre_techniques") or [])
        return []

    __table_args__ = (Index("ix_findings_severity_status", "severity", "status"),)


class RiskAssessment(Base, TimestampMixin):
    __tablename__ = "risk_assessments"
    id = Column(Integer, primary_key=True, index=True)
    finding_id = Column(Integer, ForeignKey("security_findings.id"), nullable=False, index=True)
    resource_id = Column(Integer, ForeignKey("cloud_resources.id"), nullable=True)
    score = Column(Float, nullable=False)  # 0-100
    severity = Column(String(20), nullable=False)
    factors = Column(JSON, default=dict, nullable=False)  # explainable breakdown
    mode = Column(String(10), default="demo", nullable=False)

    finding = relationship("SecurityFinding", back_populates="risk_assessments")


class AttackPath(Base, TimestampMixin):
    __tablename__ = "attack_paths"
    id = Column(Integer, primary_key=True, index=True)
    account_id = Column(Integer, ForeignKey("aws_accounts.id"), nullable=True, index=True)
    title = Column(String(500), nullable=False)
    description = Column(Text, nullable=True)
    risk_score = Column(Float, default=0.0, nullable=False)
    severity = Column(String(20), default="medium", nullable=False, index=True)
    status = Column(String(20), default="open", nullable=False)
    source = Column(String(20), default="synthetic", nullable=False)
    mode = Column(String(10), default="demo", nullable=False)

    nodes = relationship("AttackPathNode", back_populates="attack_path", cascade="all, delete-orphan")


class AttackPathNode(Base, TimestampMixin):
    __tablename__ = "attack_path_nodes"
    id = Column(Integer, primary_key=True, index=True)
    attack_path_id = Column(Integer, ForeignKey("attack_paths.id"), nullable=False, index=True)
    node_type = Column(String(50), nullable=False)  # entry|resource|privilege|target
    label = Column(String(255), nullable=False)
    resource_id = Column(Integer, ForeignKey("cloud_resources.id"), nullable=True)
    details = Column(JSON, default=dict, nullable=False)
    order = Column(Integer, default=0, nullable=False)
    parent_node_id = Column(Integer, ForeignKey("attack_path_nodes.id"), nullable=True)

    attack_path = relationship("AttackPath", back_populates="nodes")


class ComplianceFramework(Base, TimestampMixin):
    __tablename__ = "compliance_frameworks"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(50), unique=True, index=True, nullable=False)  # CIS|NIST|ISO27001
    version = Column(String(100), nullable=True)
    description = Column(Text, nullable=True)


class ComplianceControl(Base, TimestampMixin):
    __tablename__ = "compliance_controls"
    id = Column(Integer, primary_key=True, index=True)
    framework_id = Column(Integer, ForeignKey("compliance_frameworks.id"), nullable=False, index=True)
    control_id = Column(String(50), nullable=False, index=True)  # e.g. 2.1.1
    title = Column(String(500), nullable=False)
    description = Column(Text, nullable=True)
    status = Column(String(20), default="non_compliant", nullable=False, index=True)  # compliant|non_compliant|not_applicable
    severity = Column(String(20), default="medium", nullable=False)
    rule_id = Column(String(50), nullable=True, index=True)
    source = Column(String(20), default="synthetic", nullable=False)
    mode = Column(String(10), default="demo", nullable=False)

    framework = relationship("ComplianceFramework")

    __table_args__ = (UniqueConstraint("framework_id", "control_id", name="uq_framework_control"),)


class RemediationAction(Base, TimestampMixin):
    __tablename__ = "remediation_actions"
    id = Column(Integer, primary_key=True, index=True)
    finding_id = Column(Integer, ForeignKey("security_findings.id"), nullable=False, index=True)
    action_type = Column(String(100), nullable=False)  # e.g. enable_s3_block_public_access
    status = Column(String(30), default="pending", nullable=False, index=True)  # pending|approved|executed_simulated|executed|failed|rejected
    executed_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    details = Column(JSON, default=dict, nullable=False)
    mode = Column(String(10), default="demo", nullable=False)  # demo executions are SIMULATED only
    result = Column(Text, nullable=True)

    finding = relationship("SecurityFinding", back_populates="remediation_actions")


class AuditLog(Base, TimestampMixin):
    __tablename__ = "audit_logs"
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True, index=True)
    action = Column(String(255), nullable=False, index=True)
    entity_type = Column(String(100), nullable=True)
    entity_id = Column(Integer, nullable=True)
    details = Column(JSON, default=dict, nullable=False)
    ip_address = Column(String(45), nullable=True)

    user = relationship("User", back_populates="audit_logs")


class Notification(Base, TimestampMixin):
    __tablename__ = "notifications"
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True, index=True)
    title = Column(String(255), nullable=False)
    message = Column(Text, nullable=False)
    severity = Column(String(20), default="info", nullable=False)
    is_read = Column(Boolean, default=False, nullable=False, index=True)
    link = Column(String(512), nullable=True)
    source = Column(String(20), default="synthetic", nullable=False)
    mode = Column(String(10), default="demo", nullable=False)


class ScanSchedule(Base, TimestampMixin):
    __tablename__ = "scan_schedules"
    id = Column(Integer, primary_key=True, index=True)
    account_id = Column(Integer, ForeignKey("aws_accounts.id"), nullable=False, index=True)
    name = Column(String(255), nullable=False)
    cron_expression = Column(String(100), nullable=False)
    regions = Column(JSON, default=list, nullable=False)
    enabled = Column(Boolean, default=True, nullable=False)
    mode = Column(String(10), default="demo", nullable=False)


class GeneratedReport(Base, TimestampMixin):
    """Metadata for reports generated by POST /reports/generate (file on disk)."""
    __tablename__ = "generated_reports"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(255), nullable=False)
    format = Column(String(10), nullable=False)  # csv|json|pdf
    file_path = Column(String(1024), nullable=False)
    findings_count = Column(Integer, default=0, nullable=False)
    created_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    mode = Column(String(10), default="demo", nullable=False)
