"""Test setup: fresh temp SQLite DB per test module.

Env vars are set BEFORE importing the app so the global engine points at a
temp file; each module then gets its own engine + tables via the `client`
fixture, with get_db overridden (get_current_user resolves through the
same override, so auth works against the module DB).
"""
import os
import tempfile

os.environ["DATABASE_URL"] = "sqlite:///" + os.path.join(tempfile.mkdtemp(), "test_global.db")
os.environ["SECRET_KEY"] = "test-secret-key-for-pytest-only"
os.environ["ENVIRONMENT"] = "development"

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402

from app.core.deps import get_db  # noqa: E402
from app.database.base import Base  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    db_path = tmp_path_factory.mktemp("db") / "test.db"
    engine = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False})
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    TestingSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    def override_get_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.clear()
    engine.dispose()


@pytest.fixture(scope="module")
def admin_headers(client):
    client.post("/api/v1/auth/register", json={
        "email": "admin@cypherion.dev", "password": "Admin@1234",
        "full_name": "Admin", "role": "admin"})
    r = client.post("/api/v1/auth/login", data={"username": "admin@cypherion.dev", "password": "Admin@1234"})
    assert r.status_code == 200, r.text
    token = r.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture(scope="module")
def viewer_headers(client):
    client.post("/api/v1/auth/register", json={
        "email": "viewer@cypherion.dev", "password": "Viewer@1234",
        "full_name": "Viewer", "role": "viewer"})
    r = client.post("/api/v1/auth/login", data={"username": "viewer@cypherion.dev", "password": "Viewer@1234"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def seed(client, headers):
    r = client.post("/api/v1/demo/seed", headers=headers)
    assert r.status_code == 200, r.text
    return r.json()
