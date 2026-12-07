"""Demo endpoints: seed synthetic data / reset demo-only data."""
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.deps import get_db
from app.core.security import get_current_user
from app.models.models import User
from app.services.demo_seed import reset_demo_data, seed_demo_data

router = APIRouter(prefix="/demo", tags=["demo"])


@router.post("/seed", response_model=dict)
def seed(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    counts = seed_demo_data(db)
    return {"status": "seeded", "demo_user": "demo@cypherion.local", **counts,
            "note": "All seeded data is synthetic (source=synthetic, mode=demo)."}


@router.post("/reset", response_model=dict)
def reset(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    counts = reset_demo_data(db)
    return {"status": "reset", "deleted_demo_only": counts,
            "note": "Only demo-mode data was deleted; live data was never touched."}
