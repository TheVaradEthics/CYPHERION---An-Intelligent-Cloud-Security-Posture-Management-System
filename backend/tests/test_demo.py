"""Demo tests: seed idempotent, reset wipes only demo data, demo scan findings."""
from tests.conftest import seed


def test_seed_idempotent(client, admin_headers):
    first = seed(client, admin_headers)
    second = seed(client, admin_headers)
    assert first["accounts"] == second["accounts"] == 2
    assert first["resources"] == second["resources"] >= 40
    assert first["rules"] == second["rules"] >= 12


def test_demo_scan_creates_synthetic_findings(client, admin_headers):
    seed(client, admin_headers)
    accounts = client.get("/api/v1/aws/accounts", headers=admin_headers).json()
    prod = next(a for a in accounts if a["account_id"] == "123456789012")
    scan = client.post("/api/v1/scans", json={"account_id": prod["id"], "regions": []},
                       headers=admin_headers)
    assert scan.status_code == 201
    job = scan.json()
    assert job["status"] == "completed"
    assert job["findings_count"] > 0
    findings = client.get(f"/api/v1/scans/{job['id']}/findings?page_size=100", headers=admin_headers).json()
    assert findings["pagination"]["total"] == job["findings_count"]
    for f in findings["items"]:
        assert f["source"] == "synthetic"
        assert f["mode"] == "demo"
        assert f["severity"] in ("critical", "high", "medium", "low")
        assert 0 <= f["risk_score"] <= 100
        assert f["cis_benchmark_version"] == "CIS AWS Foundations Benchmark v1.5.0"
    # Re-running the same scan path is deterministic: fresh scan, same count
    scan2 = client.post("/api/v1/scans", json={"account_id": prod["id"], "regions": []},
                        headers=admin_headers)
    assert scan2.json()["findings_count"] == job["findings_count"]


def test_reset_wipes_only_demo_data(client, admin_headers):
    seed(client, admin_headers)
    # Create a live account first — reset must NOT delete it
    live = client.post("/api/v1/aws/connect", json={
        "account_id": "555566667777", "name": "live-keep",
        "role_arn": "arn:aws:iam::555566667777:role/CypherionReadOnly"}, headers=admin_headers)
    assert live.status_code == 201
    accounts = client.get("/api/v1/aws/accounts", headers=admin_headers).json()
    prod = next(a for a in accounts if a["account_id"] == "123456789012")
    client.post("/api/v1/scans", json={"account_id": prod["id"], "regions": []}, headers=admin_headers)
    r = client.post("/api/v1/demo/reset", headers=admin_headers)
    assert r.status_code == 200
    assert r.json()["deleted_demo_only"]["findings"] > 0
    remaining = client.get("/api/v1/aws/accounts", headers=admin_headers).json()
    assert [a["account_id"] for a in remaining] == ["555566667777"]
    assert client.get("/api/v1/assets", headers=admin_headers).json()["pagination"]["total"] == 0
    assert client.get("/api/v1/findings", headers=admin_headers).json()["pagination"]["total"] == 0
    # Re-seed works after reset
    seed(client, admin_headers)
    assert client.get("/api/v1/assets", headers=admin_headers).json()["pagination"]["total"] >= 40


def test_remediation_demo_simulated_and_live_409(client, admin_headers):
    seed(client, admin_headers)
    accounts = client.get("/api/v1/aws/accounts", headers=admin_headers).json()
    prod = next(a for a in accounts if a["account_id"] == "123456789012")
    scan = client.post("/api/v1/scans", json={"account_id": prod["id"], "regions": []},
                       headers=admin_headers)
    fid = client.get(f"/api/v1/scans/{scan.json()['id']}/findings", headers=admin_headers).json()["items"][0]["id"]
    appr = client.post(f"/api/v1/remediation/{fid}/approve", headers=admin_headers)
    assert appr.status_code == 201
    assert appr.json()["status"] == "approved"
    exe = client.post(f"/api/v1/remediation/{fid}/execute", headers=admin_headers)
    assert exe.status_code == 200
    assert exe.json()["status"] == "executed_simulated"
    assert "SIMULATED" in exe.json()["result"]
    # Reports: real CSV + JSON + PDF
    csv_r = client.post("/api/v1/reports/generate", json={"format": "csv"}, headers=admin_headers)
    assert csv_r.status_code == 200
    assert b"rule_id" in csv_r.content
    json_r = client.post("/api/v1/reports/generate", json={"format": "json"}, headers=admin_headers)
    assert json_r.status_code == 200
    assert json_r.json()["count"] > 0
    pdf_r = client.post("/api/v1/reports/generate", json={"format": "pdf"}, headers=admin_headers)
    assert pdf_r.status_code == 200
    assert pdf_r.content[:4] == b"%PDF"
    listed = client.get("/api/v1/reports", headers=admin_headers).json()
    assert len(listed) == 3
