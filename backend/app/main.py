"""CYPHERION backend — FastAPI app.

CORS is env-configurable. /health returns {status: "ok"}.
All routers live under /api/v1. Global error handling returns a consistent
JSON shape. Rate limiting is a simple in-memory sliding-window limiter
(200 requests/minute per client IP, /health exempt) — no heavy dependency.
"""
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from app.api import (
    attack_paths, assets, auth, aws, compliance, dashboard, demo, findings,
    monitoring, notifications, remediation, reports, risk, scans,
)
from app.core.config import get_settings
from app.database.base import Base
from app.database.session import engine

# Import models so Base.metadata covers every table (also used by alembic).
import app.models.models  # noqa: F401

settings = get_settings()

RATE_LIMIT_PER_MINUTE = 200
_rate_buckets: dict[str, deque] = defaultdict(deque)


class SimpleRateLimiter(BaseHTTPMiddleware):
    """In-memory sliding-window limiter. Single-process only; a production
    deployment should use a shared store (e.g. Redis)."""

    async def dispatch(self, request: Request, call_next):
        if request.url.path == "/health":
            return await call_next(request)
        client = request.client.host if request.client else "unknown"
        now = time.monotonic()
        bucket = _rate_buckets[client]
        while bucket and bucket[0] <= now - 60:
            bucket.popleft()
        if len(bucket) >= RATE_LIMIT_PER_MINUTE:
            return JSONResponse(status_code=429, content={"detail": "Rate limit exceeded"})
        bucket.append(now)
        return await call_next(request)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Dev convenience: ensure tables exist. Production uses alembic migrations.
    Base.metadata.create_all(bind=engine)
    # Ensure default demo data and user exist when running the application (not under pytest)
    import os
    if not os.environ.get("PYTEST_CURRENT_TEST") and "test" not in settings.DATABASE_URL:
        from app.database.session import SessionLocal
        from app.models.models import User, ScanJob, AWSAccount
        from app.services.demo_seed import seed_demo_data
        from app.services.demo_scanner import run_demo_scan
        db = SessionLocal()
        try:
            if not db.query(User).filter(User.email == "demo@cypherion.local").first():
                seed_demo_data(db)
                db.commit()
            if db.query(ScanJob).filter(ScanJob.mode == "demo").count() == 0:
                prod = db.query(AWSAccount).filter(AWSAccount.account_id == "123456789012").first()
                if prod:
                    job = ScanJob(
                        account_id=prod.id,
                        regions=["ap-south-1", "us-east-1", "eu-west-1"],
                        status="completed",
                        mode="demo",
                        source="synthetic",
                        message="Initial baseline scan completed"
                    )
                    db.add(job)
                    db.commit()
                    db.refresh(job)
                    run_demo_scan(db, job)
        finally:
            db.close()
    yield


app = FastAPI(title="CYPHERION", description="Cloud Security Posture Management for AWS", version="0.1.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(SimpleRateLimiter)


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    return JSONResponse(status_code=500, content={"detail": "Internal server error", "error": str(exc)})


@app.get("/health")
def health():
    return {"status": "ok"}


for _router in (auth, aws, assets, scans, findings, risk, attack_paths, compliance,
                remediation, reports, monitoring, notifications, dashboard, demo):
    app.include_router(_router.router, prefix="/api/v1")
