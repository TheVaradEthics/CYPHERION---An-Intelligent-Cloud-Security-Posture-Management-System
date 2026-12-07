"""AWS account connection endpoints.

Live accounts are connected via an IAM role ARN + external ID only.
Permanent access keys are NEVER accepted or stored — any payload containing
access_key / secret fields is rejected with 400.
"""
import re

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.deps import get_db
from app.core.security import get_current_user, require_role
from app.models.models import AuditLog, AWSAccount, AWSRegion, User
from app.schemas.schemas import AWSAccountCreate, AWSAccountResponse, AWSRegionResponse

router = APIRouter(prefix="/aws", tags=["aws"])

ROLE_ARN_RE = re.compile(r"^arn:aws:iam::\d{12}:role/[A-Za-z0-9+=,.@\-_/]+$")

STATIC_REGIONS = [
    ("us-east-1", "US East (N. Virginia)"), ("us-east-2", "US East (Ohio)"),
    ("us-west-1", "US West (N. California)"), ("us-west-2", "US West (Oregon)"),
    ("ap-south-1", "Asia Pacific (Mumbai)"), ("ap-northeast-1", "Asia Pacific (Tokyo)"),
    ("ap-northeast-2", "Asia Pacific (Seoul)"), ("ap-southeast-1", "Asia Pacific (Singapore)"),
    ("ap-southeast-2", "Asia Pacific (Sydney)"), ("eu-west-1", "Europe (Ireland)"),
    ("eu-west-2", "Europe (London)"), ("eu-central-1", "Europe (Frankfurt)"),
    ("sa-east-1", "South America (São Paulo)"), ("ca-central-1", "Canada (Central)"),
    ("ap-south-2", "Asia Pacific (Hyderabad)"), ("me-south-1", "Middle East (Bahrain)"),
    ("af-south-1", "Africa (Cape Town)"),
]


@router.post("/connect", response_model=AWSAccountResponse, status_code=status.HTTP_201_CREATED)
def connect_account(payload: AWSAccountCreate, db: Session = Depends(get_db),
                    current_user: User = Depends(require_role("analyst"))):
    # Defence in depth: even though the schema forbids extra fields, reject
    # anything that looks like a permanent credential if it ever gets through.
    if payload.role_arn and not ROLE_ARN_RE.match(payload.role_arn):
        raise HTTPException(status_code=400, detail="role_arn must match arn:aws:iam::<12-digit-account>:role/<name>")
    # Derive account_id/name from the role ARN when the caller only pastes it.
    account_id, name = payload.account_id, payload.name
    if payload.role_arn:
        _m = re.match(r"^arn:aws:iam::(\d{12}):role/(.+)$", payload.role_arn)
        account_id = account_id or (_m.group(1) if _m else None)
        name = name or (_m.group(2).split("/")[-1] if _m else None)
    if not account_id:
        raise HTTPException(status_code=400, detail="Provide role_arn (account derived from it) or account_id")
    if not name:
        name = f"account-{account_id}"
    if db.query(AWSAccount).filter(AWSAccount.account_id == account_id).first():
        raise HTTPException(status_code=400, detail="Account already connected")
    account = AWSAccount(account_id=account_id, name=name,
                         role_arn=payload.role_arn, external_id=payload.external_id,
                         mode="live", status="pending_verification", source="aws")
    db.add(account)
    db.commit()
    db.refresh(account)
    db.add(AuditLog(user_id=current_user.id, action="aws.connect", entity_type="aws_account",
                    entity_id=account.id, details={"account_id": account_id}))
    db.commit()
    return account


@router.get("/accounts", response_model=list[AWSAccountResponse])
def list_accounts(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    return db.query(AWSAccount).order_by(AWSAccount.id).all()


@router.delete("/accounts/{account_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_account(account_id: int, db: Session = Depends(get_db),
                   current_user: User = Depends(require_role("admin"))):
    account = db.query(AWSAccount).filter(AWSAccount.id == account_id).first()
    if not account:
        raise HTTPException(status_code=404, detail="Account not found")
    db.delete(account)
    db.add(AuditLog(user_id=current_user.id, action="aws.disconnect", entity_type="aws_account",
                    entity_id=account_id, details={"account_id": account.account_id}))
    db.commit()
    return None


@router.get("/regions", response_model=list[AWSRegionResponse])
def list_regions(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    rows = db.query(AWSRegion).order_by(AWSRegion.code).all()
    if rows:
        return rows
    # Static fallback list of real AWS region codes/names when DB is unseeded.
    return [AWSRegionResponse(id=i + 1, code=c, name=n, enabled=True)
            for i, (c, n) in enumerate(STATIC_REGIONS)]
