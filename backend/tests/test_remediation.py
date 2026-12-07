"""Remediation tests: templates for every rule, approve/execute guards."""
from app.remediation.templates import (
    approval_workflow,
    cli_commands,
    remediation_detail,
    rollback_guidance,
    terraform_template,
)
from app.services.rule_catalog import RULE_CATALOG
from tests.conftest import seed


def test_every_rule_has_cli_and_steps():
    for rule in RULE_CATALOG:
        assert cli_commands(rule["rule_id"]), f"{rule['rule_id']}: no CLI commands"
        detail = remediation_detail(rule["rule_id"])
        assert detail["found"] is True
        assert detail["steps"], f"{rule['rule_id']}: no steps"
        assert detail["rollback_guidance"], f"{rule['rule_id']}: no rollback guidance"


def test_terraform_template_or_reason():
    tf, reason = terraform_template("CYP-S3-001")
    assert tf and "aws_s3_bucket_public_access_block" in tf and reason is None
    # CYP-S3-007 cannot be expressed in Terraform (needs root MFA): None + reason
    tf2, reason2 = terraform_template("CYP-S3-007")
    assert tf2 is None and reason2
    assert "TODO" not in (reason2 or "").upper()
    tf3, reason3 = terraform_template("CYP-NOPE-999")
    assert tf3 is None and reason3


def test_rollback_guidance_present():
    assert "Rollback" in rollback_guidance("CYP-S3-001")
    assert rollback_guidance("CYP-KMS-001")  # generic guidance, not empty


def test_approval_workflow_guards():
    demo = approval_workflow({"mode": "demo"}, approver_role="analyst")
    assert demo["allowed"] is True and demo["simulated"] is True
    live = approval_workflow({"mode": "live"}, approver_role="admin")
    assert live["allowed"] is False  # live execution never approved here
    viewer = approval_workflow({"mode": "demo"}, approver_role="viewer")
    assert viewer["allowed"] is False


def test_template_endpoint(client, admin_headers):
    seed(client, admin_headers)
    r = client.get("/api/v1/remediation/templates/CYP-S3-001", headers=admin_headers)
    assert r.status_code == 200
    body = r.json()
    assert body["steps"] and body["cli_commands"] and body["terraform"]
    assert body["rollback_guidance"]
    r2 = client.get("/api/v1/remediation/templates/CYP-S3-007", headers=admin_headers)
    assert r2.status_code == 200
    assert r2.json()["terraform"] is None
    assert r2.json()["terraform_unavailable_reason"]
    assert client.get("/api/v1/remediation/templates/CYP-NOPE-999", headers=admin_headers).status_code == 404


def test_live_execute_returns_409_via_api(client, admin_headers):
    """A live-mode finding can never be executed through the API."""
    from app.core.deps import get_db
    from app.main import app
    from app.models.models import AWSAccount, SecurityFinding
    seed(client, admin_headers)
    db = next(app.dependency_overrides[get_db]())
    try:
        live_acct = AWSAccount(account_id="444455556666", name="live-test", mode="live",
                               status="verified", source="aws",
                               role_arn="arn:aws:iam::444455556666:role/CypherionReadOnly")
        db.add(live_acct)
        db.flush()
        finding = SecurityFinding(
            account_id=live_acct.id, rule_id="CYP-S3-001", title="live finding",
            service="S3", severity="critical", risk_score=90.0, status="open",
            evidence={}, source="aws", mode="live")
        db.add(finding)
        db.commit()
        fid = finding.id
    finally:
        db.close()
    appr = client.post(f"/api/v1/remediation/{fid}/approve", headers=admin_headers)
    assert appr.status_code == 201
    exe = client.post(f"/api/v1/remediation/{fid}/execute", headers=admin_headers)
    assert exe.status_code == 409
