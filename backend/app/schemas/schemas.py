"""Pydantic v2 schemas for every model: create/response/pagination."""
from datetime import datetime
from typing import Any, Optional

from pydantic import AliasChoices, BaseModel, ConfigDict, EmailStr, Field, computed_field


class ORMBase(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class Pagination(BaseModel):
    total: int
    page: int
    page_size: int
    pages: int


def paginate(query, page: int, page_size: int):
    """Apply limit/offset to a SQLAlchemy query; returns (items, Pagination)."""
    total = query.count()
    items = query.offset((page - 1) * page_size).limit(page_size).all()
    pages = (total + page_size - 1) // page_size if total else 0
    return items, Pagination(total=total, page=page, page_size=page_size, pages=pages)


# ---- Users / auth ----
class UserCreate(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8)
    full_name: Optional[str] = None
    role: str = "viewer"


class UserResponse(ORMBase):
    id: int
    email: str
    full_name: Optional[str] = None
    role: str
    is_active: bool
    created_at: Optional[datetime] = None


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"


class RefreshRequest(BaseModel):
    refresh_token: str


# ---- AWS accounts / regions ----
class AWSAccountCreate(BaseModel):
    # account_id/name are optional: when a role_arn is given they are derived
    # from it (12-digit account + role name), which is what the Settings UI sends.
    account_id: Optional[str] = Field(default=None, pattern=r"^\d{12}$")
    name: Optional[str] = None
    role_arn: Optional[str] = None
    external_id: Optional[str] = None
    regions: list[str] = Field(default_factory=list)

    model_config = ConfigDict(extra="forbid")  # reject access_key / secret fields


class AWSAccountResponse(ORMBase):
    id: int
    account_id: str
    name: str
    role_arn: Optional[str] = None
    mode: str
    status: str
    created_at: Optional[datetime] = None


class AWSRegionResponse(ORMBase):
    id: int
    code: str
    name: str
    enabled: bool


# ---- Resources / assets ----
class CloudResourceResponse(ORMBase):
    id: int
    account_id: int
    region: str
    service: str
    resource_type: str
    resource_id: str
    name: str
    config: dict = {}
    tags: dict = {}
    source: str
    mode: str
    created_at: Optional[datetime] = None


# ---- Rules ----
class SecurityRuleResponse(ORMBase):
    id: int
    rule_id: str
    name: str
    service: str
    severity: str
    description: Optional[str] = None
    cis_control: Optional[str] = None
    cis_benchmark_version: str
    cis_verified: bool
    remediation: dict = {}
    mitre_techniques: list = []
    enabled: bool


# ---- Scans ----
class ScanCreate(BaseModel):
    account_id: int
    regions: list[str] = Field(default_factory=list)
    # Explicit opt-in only: run a live scan synchronously in-process when no
    # worker is configured. Default False keeps the honest 202-queued path.
    allow_sync_live: bool = False


class ScanJobResponse(ORMBase):
    id: int
    account_id: int
    account_name: Optional[str] = None
    regions: list = []
    status: str
    mode: str
    source: str
    started_at: Optional[datetime] = None
    finished_at: Optional[datetime] = None
    findings_count: int
    message: Optional[str] = None
    created_at: Optional[datetime] = None


class ScanResultResponse(ORMBase):
    id: int
    scan_job_id: int
    rule_id: str
    resource_id: Optional[int] = None
    passed: bool
    details: dict = {}


# ---- Findings ----
class FindingResponse(ORMBase):
    id: int
    scan_job_id: Optional[int] = None
    resource_id: Optional[int] = None
    account_id: Optional[int] = None
    rule_id: str
    title: str
    service: str
    severity: str
    risk_score: float
    status: str
    evidence: dict = {}
    cis_control: Optional[str] = None
    cis_benchmark_version: str
    cis_verified: bool
    description: Optional[str] = None
    remediation: dict = {}
    source: str
    mode: str
    created_at: Optional[datetime] = None
    mitre_techniques: list[str] = Field(default_factory=list)


class FindingStatusUpdate(BaseModel):
    status: str = Field(pattern=r"^(open|acknowledged|resolved|false_positive)$")


class RiskAssessmentResponse(ORMBase):
    id: int
    finding_id: int
    resource_id: Optional[int] = None
    score: float
    severity: str
    factors: dict = {}


# ---- Attack paths ----
class AttackPathNodeResponse(ORMBase):
    id: int
    attack_path_id: int
    node_type: str
    label: str
    resource_id: Optional[int] = None
    details: dict = {}
    order: int
    parent_node_id: Optional[int] = None


class AttackPathResponse(ORMBase):
    id: int
    account_id: Optional[int] = None
    title: str
    description: Optional[str] = None
    risk_score: float
    severity: str
    status: str
    source: str
    mode: str
    nodes: list[AttackPathNodeResponse] = []


# ---- Compliance ----
class ComplianceFrameworkResponse(ORMBase):
    id: int
    name: str
    version: Optional[str] = None
    description: Optional[str] = None


class ComplianceControlResponse(ORMBase):
    id: int
    framework_id: int
    control_id: str
    title: str
    description: Optional[str] = None
    status: str
    severity: str
    rule_id: Optional[str] = None
    source: str
    mode: str


# ---- Remediation ----
class RemediationActionResponse(ORMBase):
    id: int
    finding_id: int
    action_type: str
    status: str
    executed_by: Optional[int] = None
    details: dict = {}
    mode: str
    result: Optional[str] = None
    created_at: Optional[datetime] = None


# ---- Audit / notifications / schedules / reports ----
class AuditLogResponse(ORMBase):
    id: int
    user_id: Optional[int] = None
    action: str
    entity_type: Optional[str] = None
    entity_id: Optional[int] = None
    details: dict = {}
    created_at: Optional[datetime] = None


class NotificationResponse(ORMBase):
    id: int
    user_id: Optional[int] = None
    title: str
    message: str
    severity: str
    is_read: bool
    link: Optional[str] = None
    created_at: Optional[datetime] = None


class ScanScheduleCreate(BaseModel):
    account_id: int
    name: str
    # Accept both "cron_expression" and the UI's shorter "cron".
    cron_expression: str = Field(validation_alias=AliasChoices("cron_expression", "cron"))
    regions: list[str] = Field(default_factory=list)
    enabled: bool = True


class ScanScheduleUpdate(BaseModel):
    name: Optional[str] = None
    cron_expression: Optional[str] = Field(default=None, validation_alias=AliasChoices("cron_expression", "cron"))
    regions: Optional[list[str]] = None
    enabled: Optional[bool] = None


class ScanScheduleResponse(ORMBase):
    id: int
    account_id: int
    name: str
    cron_expression: str
    regions: list = []
    enabled: bool
    mode: str
    created_at: Optional[datetime] = None

    # Short alias the UI displays (s.cron).
    @computed_field
    @property
    def cron(self) -> str:
        return self.cron_expression


class ReportGenerateRequest(BaseModel):
    format: str = Field(pattern=r"^(csv|json|pdf)$")
    severity: Optional[str] = None
    status: Optional[str] = None


class GeneratedReportResponse(ORMBase):
    id: int
    name: str
    format: str
    findings_count: int
    created_at: Optional[datetime] = None


# ---- Dashboard / risk ----
class DashboardOverview(BaseModel):
    security_score: float
    accounts_count: int
    assets_count: int
    findings_count: int
    critical_count: int
    compliance_pct: float
    findings_by_severity: dict[str, int]
    findings_by_service: dict[str, int]
    posture_history: list[dict[str, Any]]
    recent_scans: list[ScanJobResponse]
    top_risky_resources: list[dict[str, Any]]
    remediation_progress: dict[str, Any]
    mode: str
