"""Monitoring (drift/history) + threat-intel enrichment tests."""
from app.threat_intel.mitre import (
    TECHNIQUES,
    StaticMitreProvider,
    ThreatIntelProvider,
    enrich_finding,
    lookup_technique,
)
from tests.conftest import seed


def test_mitre_only_known_techniques():
    assert set(TECHNIQUES) == {"T1078", "T1078.004", "T1580", "T1526", "T1552", "T1530", "T1110"}
    assert lookup_technique("T1078")["name"] == "Valid Accounts"
    assert lookup_technique("T1078")["tactic"] == "Initial Access"
    assert lookup_technique("T9999") is None
    assert issubclass(StaticMitreProvider, ThreatIntelProvider)


def test_enrich_finding_drops_unknown_ids():
    refs = enrich_finding({"mitre_techniques": ["T1078", "T9999", "T1530"]})
    assert [r["id"] for r in refs] == ["T1078", "T1530"]
    assert refs[0]["name"] == "Valid Accounts"
    assert enrich_finding({"mitre_techniques": []}) == []
    assert enrich_finding({}) == []


def test_monitoring_history_returns_real_trend(client, admin_headers):
    seed(client, admin_headers)
    body = client.get("/api/v1/monitoring/history", headers=admin_headers).json()
    assert body["items"] == [] and body["trend"] == [] and body["drift"] is None
    accounts = client.get("/api/v1/aws/accounts", headers=admin_headers).json()
    prod = next(a for a in accounts if a["account_id"] == "123456789012")
    staging = next(a for a in accounts if a["account_id"] == "210987654321")
    client.post("/api/v1/scans", json={"account_id": prod["id"], "regions": []}, headers=admin_headers)
    client.post("/api/v1/scans", json={"account_id": staging["id"], "regions": []}, headers=admin_headers)
    body = client.get("/api/v1/monitoring/history", headers=admin_headers).json()
    assert len(body["items"]) == 2
    assert len(body["trend"]) == 2
    for point in body["trend"]:
        assert 0 <= point["security_score"] <= 100
        assert point["findings_count"] > 0
    assert body["drift"] is not None
    assert body["drift"]["new_count"] + body["drift"]["persisting_count"] > 0
    assert body["drift"]["latest_scan_id"] != body["drift"]["previous_scan_id"]


def test_monitoring_drift_endpoint(client, admin_headers):
    seed(client, admin_headers)
    accounts = client.get("/api/v1/aws/accounts", headers=admin_headers).json()
    prod = next(a for a in accounts if a["account_id"] == "123456789012")
    s1 = client.post("/api/v1/scans", json={"account_id": prod["id"], "regions": []}, headers=admin_headers).json()
    s2 = client.post("/api/v1/scans", json={"account_id": prod["id"], "regions": []}, headers=admin_headers).json()
    drift = client.get(f"/api/v1/monitoring/drift?latest_scan_id={s2['id']}&previous_scan_id={s1['id']}",
                       headers=admin_headers).json()
    assert drift["new_count"] == 0  # deterministic re-scan: nothing new
    assert drift["resolved_count"] == 0
    assert drift["persisting_count"] == s1["findings_count"]
    assert client.get("/api/v1/monitoring/drift?latest_scan_id=999999&previous_scan_id=1",
                      headers=admin_headers).status_code == 404
