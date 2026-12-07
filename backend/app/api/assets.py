"""Asset (CloudResource) endpoints."""
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.core.deps import get_db
from app.core.security import get_current_user
from app.models.models import CloudResource, User
from app.schemas.schemas import CloudResourceResponse, Pagination, paginate

router = APIRouter(prefix="/assets", tags=["assets"])


@router.get("", response_model=dict)
def list_assets(service: str | None = Query(None), search: str | None = Query(None),
                mode: str | None = Query(None), page: int = Query(1, ge=1),
                page_size: int = Query(20, ge=1, le=100),
                  size: int | None = Query(None, ge=1, le=100),
                db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    q = db.query(CloudResource)
    if service:
        q = q.filter(CloudResource.service == service)
    if mode:
        q = q.filter(CloudResource.mode == mode)
    if search:
        q = q.filter(CloudResource.name.ilike(f"%{search}%"))
    items, meta = paginate(q.order_by(CloudResource.id), page, size or page_size)
    return {"items": [CloudResourceResponse.model_validate(i) for i in items], "pagination": meta, "total": meta.total}


@router.get("/{asset_id}", response_model=CloudResourceResponse)
def get_asset(asset_id: int, db: Session = Depends(get_db),
              current_user: User = Depends(get_current_user)):
    asset = db.query(CloudResource).filter(CloudResource.id == asset_id).first()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")
    return asset
