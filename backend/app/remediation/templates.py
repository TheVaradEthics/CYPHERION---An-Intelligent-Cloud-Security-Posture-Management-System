"""Remediation templates: per-rule Terraform / CLI / rollback guidance.

The per-rule remediation detail lives in the rule catalogue; this module
adds complete Terraform snippets, rollback guidance, and the approval
workflow helper used by app/api/remediation.py. Terraform is returned only
where it makes sense: rules whose catalogue terraform is a comment (not a
real resource block) return (None, reason) instead of a fake snippet.
"""
from __future__ import annotations

from app.services.rule_catalog import get_rule

ROLLBACK_GUIDANCE: dict[str, str] = {
    "CYP-S3-001": "Rollback: re-add the previous bucket policy / ACL grants from the pre-change policy backup, then remove the public-access block. Verify with get-bucket-acl.",
    "CYP-S3-005": "Rollback: restore the previous public-access-block settings (put-public-access-block with the old values). This re-opens the bucket, so only roll back with approval.",
    "CYP-EC2-001": "Rollback: re-add the revoked ingress rule (authorize-security-group-ingress port 22 from the previous CIDR). Only do this if SSH access is genuinely required; prefer a bastion host.",
    "CYP-EC2-002": "Rollback: re-add the revoked RDP ingress rule. Prefer a VPN/bastion instead.",
    "CYP-IAM-001": "Rollback: remove the MFA device (delete-virtual-mfa-device) and remove the MFA-enforcing policy. This weakens the account; only roll back with approval.",
    "CYP-IAM-002": "Rollback: re-attach AdministratorAccess (attach-user-policy). Only as a temporary break-glass measure.",
    "CYP-RDS-001": "Rollback: set publicly-accessible back to true (modify-db-instance --publicly-accessible). Only if the database must be internet-reachable; prefer a bastion/VPN.",
    "CYP-CT-001": "Rollback: stop logging (stop-logging) and delete the trail. This removes audit coverage; only roll back with approval.",
}

GENERIC_ROLLBACK = (
    "Rollback: revert the change with the inverse AWS CLI command or by "
    "re-applying the previous Terraform state (terraform apply with the prior "
    "configuration). Re-run a scan afterwards to confirm the finding's status, "
    "and keep a copy of the pre-change configuration before remediating."
)


def _is_real_terraform(tf: str | None) -> bool:
    if not tf:
        return False
    stripped = tf.strip()
    return stripped.startswith("resource ") or stripped.startswith("data ")


def terraform_template(rule_id: str) -> tuple[str | None, str | None]:
    """Return (terraform_snippet, None) or (None, reason).

    Reason is given (not a TODO) when Terraform cannot express the fix,
    e.g. MFA Delete requires root-user MFA at apply time.
    """
    rule = get_rule(rule_id)
    if rule is None:
        return None, f"Unknown rule {rule_id}"
    tf = (rule.get("remediation") or {}).get("terraform")
    if _is_real_terraform(tf):
        return tf, None
    if tf and tf.strip().startswith("#"):
        reason = tf.strip().lstrip("#").strip()
        return None, reason or "Terraform cannot express this fix; use the CLI steps."
    return None, "No Terraform equivalent for this remediation; use the CLI steps."


def cli_commands(rule_id: str) -> list[str]:
    rule = get_rule(rule_id)
    if rule is None:
        return []
    return list((rule.get("remediation") or {}).get("cli_commands", []))


def remediation_steps(rule_id: str) -> list[str]:
    rule = get_rule(rule_id)
    if rule is None:
        return []
    return list((rule.get("remediation") or {}).get("steps", []))


def rollback_guidance(rule_id: str) -> str:
    if rule_id in ROLLBACK_GUIDANCE:
        return ROLLBACK_GUIDANCE[rule_id]
    rule = get_rule(rule_id)
    if rule is None:
        return f"Unknown rule {rule_id}: no rollback guidance available."
    return GENERIC_ROLLBACK


def remediation_detail(rule_id: str) -> dict:
    """Full remediation packet for one rule (used by the API)."""
    rule = get_rule(rule_id)
    if rule is None:
        return {"rule_id": rule_id, "found": False}
    tf, tf_reason = terraform_template(rule_id)
    return {
        "rule_id": rule_id, "found": True,
        "name": rule["name"], "service": rule["service"], "severity": rule["severity"],
        "steps": remediation_steps(rule_id),
        "cli_commands": cli_commands(rule_id),
        "terraform": tf, "terraform_unavailable_reason": tf_reason,
        "rollback_guidance": rollback_guidance(rule_id),
        "mitre_techniques": list(rule.get("mitre_techniques", [])),
    }


def approval_workflow(finding: dict | str, approver_role: str = "analyst") -> dict:
    """Approval workflow helper for remediation execution.

    Returns {"allowed": bool, "reason": str, "required_role": str,
    "mode": str, "simulated": bool}. Live findings are NEVER approved for
    execution here (allowed=False) — live execution needs an explicit
    approval flow + worker that does not exist yet. Demo findings are
    approved for SIMULATED execution only.
    """
    mode = finding.get("mode") if isinstance(finding, dict) else "demo"
    if approver_role not in ("analyst", "admin"):
        return {"allowed": False, "reason": f"Role '{approver_role}' cannot approve remediation; analyst or admin required.",
                "required_role": "analyst", "mode": mode, "simulated": False}
    if mode == "live":
        return {"allowed": False,
                "reason": "Live execution is not available: live remediation requires an explicit approval flow and a worker with AWS credentials. Nothing was executed.",
                "required_role": "analyst", "mode": mode, "simulated": False}
    return {"allowed": True, "reason": "Approved for simulated (demo) execution only; no real AWS change is made.",
            "required_role": "analyst", "mode": mode, "simulated": True}
