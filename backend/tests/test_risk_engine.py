"""Risk engine tests: resource + account scores, explainability, bounds."""
from app.risk_engine.scoring import (
    account_score,
    explain_finding,
    explain_resource,
    resource_risk_score,
)
from tests.conftest import seed


class _F:
    def __init__(self, severity, rule_id="CYP-S3-001", service="S3", evidence=None):
        self.severity = severity
        self.rule_id = rule_id
        self.service = service
        self.evidence = evidence or {}


def test_resource_score_empty_is_100_and_bounded():
    assert resource_risk_score([]) == 100.0
    assert 0 <= resource_risk_score([_F("critical")]) <= 100
    assert resource_risk_score([_F("critical")]) < resource_risk_score([_F("low")])
    assert resource_risk_score([_F("critical")] * 50) >= 0


def test_resource_score_decreases_with_findings():
    s0 = resource_risk_score([])
    s1 = resource_risk_score([_F("high")])
    s3 = resource_risk_score([_F("high")] * 3)
    assert s0 > s1 > s3


def test_account_score_aggregation_and_explanation():
    findings = [_F("critical"), _F("high"), _F("medium")]
    agg = account_score(findings)
    assert agg["findings_count"] == 3
    assert agg["penalty"] == 10 + 5 + 2
    assert 0 <= agg["score"] <= 100
    assert agg["by_severity"] == {"critical": 1, "high": 1, "medium": 1}
    assert "penalty" in agg["explanation"] and "Formula" in agg["explanation"]
    empty = account_score([])
    assert empty["score"] == 100.0 and empty["penalty"] == 0


def test_explain_finding_has_all_factors_and_explanation():
    finding = {"rule_id": "CYP-S3-001", "service": "S3", "severity": "critical",
               "evidence": {"public": True}}
    resource = {"name": "prod-app-bucket", "tags": {"env": "prod"}, "config": {"public": True}}
    result = explain_finding(finding, resource)
    factors = result["factors"]
    for key in ("severity", "exposure", "asset_importance", "impact", "exploitability"):
        assert key in factors, f"missing factor {key}"
    assert factors["exposure"] == "high"  # public bucket
    assert factors["asset_importance"] == "high"  # prod
    assert factors["severity"] == "critical"
    assert 0 <= factors["impact"] <= 1 and 0 <= factors["exploitability"] <= 1
    assert isinstance(result["explanation"], str) and len(result["explanation"]) > 50
    assert result["explanation"] == factors["explanation"]
    assert result["score"] == 90.0


def test_explain_resource():
    resource = {"name": "prod-app-bucket"}
    assert explain_resource(resource, [])["score"] == 100.0
    explained = explain_resource(resource, [_F("critical"), _F("low")])
    assert 0 <= explained["score"] < 100
    assert explained["worst_severity"] == "critical"
    assert "2 open finding" in explained["explanation"]


def test_risk_api_resource_endpoint_and_account_key(client, admin_headers):
    seed(client, admin_headers)
    accounts = client.get("/api/v1/aws/accounts", headers=admin_headers).json()
    prod = next(a for a in accounts if a["account_id"] == "123456789012")
    client.post("/api/v1/scans", json={"account_id": prod["id"], "regions": []},
                headers=admin_headers)
    overview = client.get("/api/v1/risk/overview", headers=admin_headers).json()
    assert "account" in overview
    assert overview["account"]["findings_count"] == overview["open_findings"]
    assert 0 <= overview["account"]["score"] <= 100
    assets = client.get("/api/v1/assets?service=S3", headers=admin_headers).json()["items"]
    risky = client.get(f"/api/v1/risk/resource/{assets[0]['id']}", headers=admin_headers)
    assert risky.status_code == 200
    assert 0 <= risky.json()["risk_score"] <= 100
    assert risky.json()["explanation"]
    assert client.get("/api/v1/risk/resource/999999", headers=admin_headers).status_code == 404
