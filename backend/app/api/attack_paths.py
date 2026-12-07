"""Attack paths — served from the DB only. If none exist, an empty list is
returned; paths are NEVER invented."""
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session, selectinload

from app.core.deps import get_db
from app.core.security import get_current_user
from app.models.models import AttackPath, User
from app.schemas.schemas import AttackPathResponse

router = APIRouter(prefix="/attack-paths", tags=["attack-paths"])


@router.get("", response_model=list[AttackPathResponse])
def list_attack_paths(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    return db.query(AttackPath).options(selectinload(AttackPath.nodes)).order_by(AttackPath.id).all()


@router.get("/{path_id}", response_model=AttackPathResponse)
def get_attack_path(path_id: int, db: Session = Depends(get_db),
                    current_user: User = Depends(get_current_user)):
    p = db.query(AttackPath).options(selectinload(AttackPath.nodes)).filter(AttackPath.id == path_id).first()
    if not p:
        raise HTTPException(status_code=404, detail="Attack path not found")
    return p
