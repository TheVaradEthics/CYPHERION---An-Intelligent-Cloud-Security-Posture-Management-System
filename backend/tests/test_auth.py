"""Auth tests: register / login / me / wrong password / RBAC."""
from tests.conftest import seed


def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


def test_register_duplicate(client):
    r = client.post("/api/v1/auth/register", json={
        "email": "dup@cypherion.dev", "password": "Dup@12345", "role": "viewer"})
    assert r.status_code == 201
    r2 = client.post("/api/v1/auth/register", json={
        "email": "dup@cypherion.dev", "password": "Dup@12345", "role": "viewer"})
    assert r2.status_code == 400


def test_login_wrong_password(client):
    client.post("/api/v1/auth/register", json={
        "email": "wrongpw@cypherion.dev", "password": "Right@1234", "role": "viewer"})
    r = client.post("/api/v1/auth/login", data={"username": "wrongpw@cypherion.dev", "password": "Nope@1234"})
    assert r.status_code == 401


def test_login_and_me(client, admin_headers):
    r = client.get("/api/v1/auth/me", headers=admin_headers)
    assert r.status_code == 200
    assert r.json()["email"] == "admin@cypherion.dev"
    assert r.json()["role"] == "admin"


def test_me_unauthenticated(client):
    assert client.get("/api/v1/auth/me").status_code == 401


def test_refresh(client, admin_headers):
    login = client.post("/api/v1/auth/login", data={"username": "admin@cypherion.dev", "password": "Admin@1234"})
    refresh = login.json()["refresh_token"]
    r = client.post("/api/v1/auth/refresh", json={"refresh_token": refresh})
    assert r.status_code == 200
    assert r.json()["access_token"]


def test_rbac_viewer_cannot_patch_finding(client, viewer_headers, admin_headers):
    seed(client, admin_headers)
    accounts = client.get("/api/v1/aws/accounts", headers=admin_headers).json()
    acct = accounts[0]
    scan = client.post("/api/v1/scans", json={"account_id": acct["id"], "regions": []},
                       headers=admin_headers)
    assert scan.status_code == 201, scan.text
    findings = client.get(f"/api/v1/scans/{scan.json()['id']}/findings", headers=admin_headers).json()
    assert findings["pagination"]["total"] > 0
    fid = findings["items"][0]["id"]
    # viewer may not change finding status
    r = client.patch(f"/api/v1/findings/{fid}", json={"status": "resolved"}, headers=viewer_headers)
    assert r.status_code == 403
    # admin can
    r = client.patch(f"/api/v1/findings/{fid}", json={"status": "acknowledged"}, headers=admin_headers)
    assert r.status_code == 200
    assert r.json()["status"] == "acknowledged"


def test_rbac_viewer_cannot_connect_aws(client, viewer_headers):
    r = client.post("/api/v1/aws/connect", json={
        "account_id": "111122223333", "name": "x",
        "role_arn": "arn:aws:iam::111122223333:role/CypherionReadOnly"}, headers=viewer_headers)
    assert r.status_code == 403


def test_aws_connect_rejects_access_keys(client, admin_headers):
    # Extra fields are forbidden by the schema (extra="forbid")
    r = client.post("/api/v1/aws/connect", json={
        "account_id": "111122223333", "name": "x",
        "role_arn": "arn:aws:iam::111122223333:role/CypherionReadOnly",
        "access_key": "AKIAIOSFODNN7EXAMPLE", "secret_key": "wJalrXUtnFEMI"},
        headers=admin_headers)
    assert r.status_code == 422


def test_aws_connect_bad_role_arn(client, admin_headers):
    r = client.post("/api/v1/aws/connect", json={
        "account_id": "111122223333", "name": "x", "role_arn": "not-an-arn"},
        headers=admin_headers)
    assert r.status_code == 400
