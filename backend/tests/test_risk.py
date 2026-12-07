"""Risk-score formula tests."""
from app.services.risk import compute_security_score


class _F:
    def __init__(self, severity):
        self.severity = severity


def test_empty_db_scores_100():
    assert compute_security_score([]) == 100.0


def test_score_decreases_with_criticals():
    s0 = compute_security_score([])
    s1 = compute_security_score([_F("critical")])
    s5 = compute_security_score([_F("critical")] * 5)
    s_many = compute_security_score([_F("critical")] * 50)
    assert s0 == 100.0
    assert 0 <= s_many < s5 < s1 < s0


def test_score_bounded_and_severity_ordering():
    for sev in ("critical", "high", "medium", "low"):
        s = compute_security_score([_F(sev)])
        assert 0 <= s <= 100
    assert compute_security_score([_F("critical")]) < compute_security_score([_F("low")])


def test_risk_overview_endpoint_empty_then_seeded(client, admin_headers):
    r = client.get("/api/v1/risk/overview", headers=admin_headers)
    assert r.status_code == 200
    assert r.json()["overall_score"] == 100.0
    assert r.json()["open_findings"] == 0
    from tests.conftest import seed
    seed(client, admin_headers)
    accounts = client.get("/api/v1/aws/accounts", headers=admin_headers).json()
    for a in accounts:
        client.post("/api/v1/scans", json={"account_id": a["id"], "regions": []}, headers=admin_headers)
    r2 = client.get("/api/v1/risk/overview", headers=admin_headers).json()
    assert 0 < r2["overall_score"] < 100
    assert r2["open_findings"] > 0
    assert r2["findings_by_severity"]["critical"] >= 1
    assert len(r2["top_risky_resources"]) >= 1
