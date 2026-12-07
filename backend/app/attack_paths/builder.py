"""Attack-path graph engine.

Builds AttackPath + AttackPathNode rows ONLY from stored DB state (findings
+ resource configs of one scan). Relationships are explicit and documented
below; nothing is invented. If the stored data does not support a rule, no
path is emitted for it.

Relationship rules:
- AP-1: public EC2 (0.0.0.0/0 SSH ingress, CYP-EC2-001) whose config shows an
  attached overprivileged IAM role (role_admin) + a public S3 bucket in the
  same account (CYP-S3-001) -> Internet -> EC2 -> IAM role -> S3 data.
- AP-2: public S3 bucket (CYP-S3-001 or CYP-S3-006) -> Internet -> bucket ->
  data exposure.
- AP-3: Lambda with a public function URL (CYP-LAMBDA-002) and a broad
  execution role (CYP-LAMBDA-001 on the same function) -> Internet -> Lambda
  -> execution role -> privilege escalation (target: a public S3 bucket in
  the account if one exists, else the Lambda function itself).
- AP-4: public RDS instance (CYP-RDS-001) -> Internet -> RDS -> database data.
- AP-5: IAM user with console access, no MFA (CYP-IAM-001) AND an admin
  policy (CYP-IAM-002) on the SAME user -> attacker -> user -> account
  compromise.

Node shape (stored in AttackPathNode.details, which the API returns verbatim):
each node carries {"role": "entry"|"intermediate"|"target", "edges":
[{"to": <order of target node>, "label": "..."}]}. Edges reference node
`order` values within the same path. The React Flow frontend consumes
GET /api/v1/attack-paths with this shape; that contract is unchanged.
"""
from __future__ import annotations

from sqlalchemy.orm import Session

from app.models.models import AttackPath, AttackPathNode, CloudResource, ScanJob, SecurityFinding
from app.services.risk import SEVERITY_WEIGHTS, finding_risk_score

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _worst_severity(findings) -> str:
    worst = "low"
    for f in findings:
        if SEVERITY_ORDER.get(f.severity, 0) > SEVERITY_ORDER.get(worst, 0):
            worst = f.severity
    return worst


def _make_path(db: Session, job: ScanJob, title: str, description: str,
               findings, nodes: list[dict]) -> AttackPath:
    """Persist one path. nodes: [{label, node_type, role, resource_id, edges}]."""
    severity = _worst_severity(findings)
    risk = max((finding_risk_score(f.severity) for f in findings), default=0.0)
    path = AttackPath(
        account_id=job.account_id, title=title, description=description,
        risk_score=risk, severity=severity, status="open",
        source=job.source, mode=job.mode)
    db.add(path)
    db.flush()
    for i, n in enumerate(nodes):
        db.add(AttackPathNode(
            attack_path_id=path.id, node_type=n["node_type"], label=n["label"],
            resource_id=n.get("resource_id"), order=i,
            details={"role": n["role"], "edges": n.get("edges", [])}))
    db.flush()
    return path


def _node(label, node_type, role, resource_id=None, edges=None):
    return {"label": label, "node_type": node_type, "role": role,
            "resource_id": resource_id, "edges": edges or []}


def build_attack_paths(db: Session, scan_id: int) -> list[AttackPath]:
    """Build attack paths for one scan from its stored findings/resources.

    Deterministic: existing paths for the same (account, mode) are rebuilt,
    so re-running a scan never duplicates paths.
    """
    job = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
    if job is None:
        return []
    findings = db.query(SecurityFinding).filter(
        SecurityFinding.scan_job_id == scan_id).all()
    resources = db.query(CloudResource).filter(
        CloudResource.account_id == job.account_id).all()
    by_id = {r.id: r for r in resources}

    # Rebuild: drop this account/mode's previous paths (re-runs stay deterministic).
    old = db.query(AttackPath).filter(
        AttackPath.account_id == job.account_id, AttackPath.mode == job.mode).all()
    for p in old:
        db.delete(p)
    db.flush()

    def findings_for(rule_id: str):
        return [f for f in findings if f.rule_id == rule_id]

    created: list[AttackPath] = []

    # ---- AP-2: public S3 bucket -> data exposure (one path per bucket,
    # even if several rules flag the same bucket) ----
    s3_public: dict[int, list] = {}
    for f in findings_for("CYP-S3-001") + findings_for("CYP-S3-006"):
        s3_public.setdefault(f.resource_id, []).append(f)
    for resource_id, bucket_findings in s3_public.items():
        res = by_id.get(resource_id)
        name = res.name if res else resource_id
        rule_ids = ", ".join(sorted({f.rule_id for f in bucket_findings}))
        created.append(_make_path(
            db, job,
            title=f"Public S3 bucket exposes data — {name}",
            description=(
                f"AP-2: S3 bucket '{name}' is publicly accessible ({rule_ids}). "
                "Anyone on the internet can read its contents, exposing the data stored in it."),
            findings=bucket_findings,
            nodes=[
                _node("Internet", "entry", "entry",
                      edges=[{"to": 1, "label": "public access"}]),
                _node(f"Public S3 bucket: {name}", "resource", "intermediate",
                      resource_id=resource_id,
                      edges=[{"to": 2, "label": "read objects"}]),
                _node(f"Data stored in {name}", "target", "target",
                      resource_id=resource_id),
            ]))

    # ---- AP-5: IAM user without MFA + admin policy -> account compromise ----
    no_mfa = {f.resource_id: f for f in findings_for("CYP-IAM-001")}
    for f in findings_for("CYP-IAM-002"):
        other = no_mfa.get(f.resource_id)
        if other is None:
            continue
        res = by_id.get(f.resource_id)
        name = res.name if res else f.resource_id
        created.append(_make_path(
            db, job,
            title=f"IAM user without MFA has admin access — {name}",
            description=(
                f"AP-5: IAM user '{name}' has console access with no MFA ({other.rule_id}) "
                f"and the AdministratorAccess policy ({f.rule_id}). Compromising this "
                "user's password gives full administrative control of the account."),
            findings=[other, f],
            nodes=[
                _node("Attacker (no MFA required)", "entry", "entry",
                      edges=[{"to": 1, "label": "password compromise / brute force"}]),
                _node(f"IAM user: {name}", "resource", "intermediate",
                      resource_id=f.resource_id,
                      edges=[{"to": 2, "label": "uses admin privileges"}]),
                _node("AWS account (full admin control)", "target", "target",
                      resource_id=f.resource_id),
            ]))

    # ---- AP-1: public EC2 + overprivileged role -> S3 data ----
    public_s3 = findings_for("CYP-S3-001")
    for f in findings_for("CYP-EC2-001"):
        res = by_id.get(f.resource_id)
        if res is None:
            continue
        cfg = res.config or {}
        role_name = cfg.get("iam_role")
        role_resource = next(
            (r for r in resources if r.service == "IAM" and r.name == role_name), None)
        role_is_admin = bool(cfg.get("role_admin")) or bool(
            role_resource and (role_resource.config or {}).get("admin_policy"))
        if not role_is_admin:
            continue
        target_finding = public_s3[0] if public_s3 else None
        target_res = by_id.get(target_finding.resource_id) if target_finding else None
        target_name = target_res.name if target_res else "account resources"
        nodes = [
            _node("Internet", "entry", "entry",
                  edges=[{"to": 1, "label": "SSH from 0.0.0.0/0"}]),
            _node(f"Public EC2 instance: {res.name}", "resource", "intermediate",
                  resource_id=res.id, edges=[{"to": 2, "label": "assumes IAM role"}]),
            _node(f"IAM role: {role_name or 'attached role'} (admin)", "privilege", "intermediate",
                  resource_id=role_resource.id if role_resource else None,
                  edges=[{"to": 3, "label": "reads S3 data"}]),
            _node(f"S3 data: {target_name}", "target", "target",
                  resource_id=target_res.id if target_res else None),
        ]
        involved = [f] + ([target_finding] if target_finding else [])
        created.append(_make_path(
            db, job,
            title=f"Public EC2 with admin role reaches S3 data — {res.name}",
            description=(
                f"AP-1: EC2 instance '{res.name}' allows SSH from the internet ({f.rule_id}) "
                f"and has an attached IAM role with administrative privileges. An attacker "
                f"who reaches the instance can use the role to read data in S3 bucket '{target_name}'."),
            findings=involved, nodes=nodes))

    # ---- AP-3: public Lambda URL + broad role -> privilege escalation ----
    public_url = {f.resource_id: f for f in findings_for("CYP-LAMBDA-002")}
    for f in findings_for("CYP-LAMBDA-001"):
        url_f = public_url.get(f.resource_id)
        if url_f is None:
            continue
        res = by_id.get(f.resource_id)
        name = res.name if res else f.resource_id
        target_finding = public_s3[0] if public_s3 else None
        target_res = by_id.get(target_finding.resource_id) if target_finding else res
        target_label = (f"S3 data: {target_res.name}" if target_finding
                        else f"Overprivileged role of {name}")
        created.append(_make_path(
            db, job,
            title=f"Public Lambda URL with broad role — {name}",
            description=(
                f"AP-3: Lambda function '{name}' has a public function URL with no "
                f"authentication ({url_f.rule_id}) and an overly broad execution role "
                f"({f.rule_id}). Anyone can invoke it and the function runs with "
                "excessive permissions, enabling privilege escalation."),
            findings=[url_f, f],
            nodes=[
                _node("Internet", "entry", "entry",
                      edges=[{"to": 1, "label": "invoke public URL (no auth)"}]),
                _node(f"Lambda function: {name}", "resource", "intermediate",
                      resource_id=f.resource_id,
                      edges=[{"to": 2, "label": "runs with broad role"}]),
                _node(f"Lambda execution role of {name} (broad permissions)", "privilege", "intermediate",
                      resource_id=f.resource_id,
                      edges=[{"to": 3, "label": "escalates privileges"}]),
                _node(target_label, "target", "target",
                      resource_id=target_res.id if target_res else None),
            ]))

    # ---- AP-4: public RDS -> database data ----
    for f in findings_for("CYP-RDS-001"):
        res = by_id.get(f.resource_id)
        name = res.name if res else f.resource_id
        created.append(_make_path(
            db, job,
            title=f"Public RDS instance exposes database — {name}",
            description=(
                f"AP-4: RDS instance '{name}' is publicly accessible ({f.rule_id}). "
                "Anyone on the internet can reach the database endpoint; with weak or "
                "leaked credentials the data can be read or exfiltrated."),
            findings=[f],
            nodes=[
                _node("Internet", "entry", "entry",
                      edges=[{"to": 1, "label": "reach DB endpoint"}]),
                _node(f"Public RDS instance: {name}", "resource", "intermediate",
                      resource_id=f.resource_id,
                      edges=[{"to": 2, "label": "authenticate / exploit"}]),
                _node(f"Database data in {name}", "target", "target",
                      resource_id=f.resource_id),
            ]))

    db.commit()
    return created
