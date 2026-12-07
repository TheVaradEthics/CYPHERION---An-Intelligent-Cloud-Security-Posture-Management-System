"""API tests: dashboard overview after seed, findings filters/pagination, assets."""
from tests.conftest import seed


def test_dashboard_after_seed(client, admin_headers):
    seed(client, admin_headers)
    r = client.get("/api/v1/dashboard/overview", headers=admin_headers)
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["accounts_count"] == 2
    assert d["assets_count"] >= 40
    assert d["findings_count"] == 0  # no scan run yet in this module
    assert 0 <= d["security_score"] <= 100
    assert d["mode"] == "demo"


def test_demo_scan_then_dashboard(client, admin_headers):
    seed(client, admin_headers)
    accounts = client.get("/api/v1/aws/accounts", headers=admin_headers).json()
    prod = next(a for a in accounts if a["account_id"] == "123456789012")
    scan = client.post("/api/v1/scans", json={"account_id": prod["id"], "regions": []},
                       headers=admin_headers)
    assert scan.status_code == 201
    assert scan.json()["status"] == "completed"
    assert scan.json()["findings_count"] > 0
    d = client.get("/api/v1/dashboard/overview", headers=admin_headers).json()
    assert d["findings_count"] > 0
    assert d["critical_count"] > 0
    assert d["findings_by_severity"]["critical"] >= 1
    assert "S3" in d["findings_by_service"]


def test_findings_filters_and_pagination(client, admin_headers):
    seed(client, admin_headers)
    accounts = client.get("/api/v1/aws/accounts", headers=admin_headers).json()
    for a in accounts:
        client.post("/api/v1/scans", json={"account_id": a["id"], "regions": []}, headers=admin_headers)
    r = client.get("/api/v1/findings?severity=critical&page_size=5", headers=admin_headers)
    assert r.status_code == 200
    body = r.json()
    assert body["pagination"]["total"] > 0
    assert len(body["items"]) <= 5
    assert all(f["severity"] == "critical" for f in body["items"])
    r2 = client.get("/api/v1/findings?service=S3&severity=critical", headers=admin_headers)
    assert all(f["service"] == "S3" for f in r2.json()["items"])
    r3 = client.get("/api/v1/findings?page=999&page_size=10", headers=admin_headers)
    assert r3.json()["items"] == []


def test_assets_list_and_get(client, admin_headers):
    seed(client, admin_headers)
    r = client.get("/api/v1/assets?service=S3", headers=admin_headers)
    assert r.status_code == 200
    assert r.json()["pagination"]["total"] >= 5
    assert all(a["service"] == "S3" for a in r.json()["items"])
    first = r.json()["items"][0]
    r2 = client.get(f"/api/v1/assets/{first['id']}", headers=admin_headers)
    assert r2.status_code == 200
    assert r2.json()["name"] == first["name"]
    assert client.get("/api/v1/assets/999999", headers=admin_headers).status_code == 404


def test_regions_and_compliance_and_attack_paths(client, admin_headers):
    seed(client, admin_headers)
    regs = client.get("/api/v1/aws/regions", headers=admin_headers).json()
    assert any(x["code"] == "ap-south-1" for x in regs)
    comp = client.get("/api/v1/compliance?framework=CIS", headers=admin_headers).json()
    assert comp["total_controls"] == 10
    assert 0 <= comp["compliance_pct"] <= 100
    fw = client.get("/api/v1/compliance/frameworks", headers=admin_headers).json()
    assert {f["name"] for f in fw} == {"CIS", "NIST", "ISO27001"}
    ap = client.get("/api/v1/attack-paths", headers=admin_headers).json()
    assert ap == []  # nothing invented


def test_live_scan_returns_202_without_fake_results(client, admin_headers):
    r = client.post("/api/v1/aws/connect", json={
        "account_id": "999988887777", "name": "live-test",
        "role_arn": "arn:aws:iam::999988887777:role/CypherionReadOnly"}, headers=admin_headers)
    assert r.status_code == 201, r.text
    acct_id = r.json()["id"]
    scan = client.post("/api/v1/scans", json={"account_id": acct_id, "regions": ["us-east-1"]},
                       headers=admin_headers)
    assert scan.status_code == 202, scan.text
    assert scan.json()["status"] == "queued"
    findings = client.get(f"/api/v1/scans/{scan.json()['id']}/findings", headers=admin_headers).json()
    assert findings["pagination"]["total"] == 0
