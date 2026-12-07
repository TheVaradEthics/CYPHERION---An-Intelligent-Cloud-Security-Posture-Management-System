"""Compliance tests: assessment totals consistent, mappings honest."""
from app.compliance.assessment import compute_assessment
from app.compliance.mappings import CIS_MAPPINGS, ISO_MAPPINGS, NIST_MAPPINGS
from tests.conftest import seed


def test_cis_mappings_only_ten_verified():
    assert len(CIS_MAPPINGS) == 10
    assert all(v["verified"] for v in CIS_MAPPINGS.values())
    assert all(v["rule_ids"] for v in CIS_MAPPINGS.values())


def test_nist_iso_mappings_unverified_with_notes():
    for mapping in (NIST_MAPPINGS, ISO_MAPPINGS):
        assert mapping
        for control_id, v in mapping.items():
            assert v["verified"] is False, f"{control_id} must be verified=False"
            assert v["note"], f"{control_id} needs a verification note"
    assert "A.9.2" in ISO_MAPPINGS and "A.12.4" in ISO_MAPPINGS
    assert "A.13.1" in ISO_MAPPINGS and "A.18.1" in ISO_MAPPINGS
    assert "PR.AC-1" in NIST_MAPPINGS and "ID.RA-1" in NIST_MAPPINGS


def test_assessment_totals_consistent_before_scan(client, admin_headers):
    seed(client, admin_headers)
    body = client.get("/api/v1/compliance?framework=CIS", headers=admin_headers).json()
    assert body["total_controls"] == 10
    assert body["passed"] + body["failed"] + body["not_applicable"] + body["not_evaluated"] == 10
    assert body["not_evaluated"] == 10  # nothing evaluated yet
    assert body["coverage"] == 0.0
    assert body["compliance_pct"] == 0.0  # stored status: nothing compliant yet


def test_assessment_after_scan(client, admin_headers):
    seed(client, admin_headers)
    accounts = client.get("/api/v1/aws/accounts", headers=admin_headers).json()
    for a in accounts:
        client.post("/api/v1/scans", json={"account_id": a["id"], "regions": []},
                    headers=admin_headers)
    for fw, total in (("CIS", 10), ("NIST", 7), ("ISO27001", 8)):
        body = client.get(f"/api/v1/compliance?framework={fw}", headers=admin_headers).json()
        assert body["total_controls"] == total
        assert body["passed"] + body["failed"] + body["not_applicable"] + body["not_evaluated"] == total
        assert body["coverage"] == 100.0  # every mapped rule was evaluated
        assert body["not_evaluated"] == 0
        assert body["failed"] > 0  # seeded misconfigurations exist
        assert 0 <= body["assessment_compliance_pct"] <= 100


def test_compute_assessment_direct_and_unknown_framework(client, admin_headers):
    seed(client, admin_headers)
    from app.core.deps import get_db
    from app.main import app
    db = next(app.dependency_overrides[get_db]())
    try:
        result = compute_assessment(db, "CIS")
        assert result["total"] == 10
        assert result["passed"] + result["failed"] + result["not_applicable"] + result["not_evaluated"] == 10
        # Earlier tests in this module already ran scans, so coverage is 100
        # (every mapped rule evaluated); the invariant is 0..100, not 0.
        assert 0.0 <= result["coverage"] <= 100.0
        assert result["not_evaluated"] == 0  # scans ran earlier in this module
        unknown = compute_assessment(db, "NOPE")
        assert unknown["total"] == 0 and unknown["compliance_pct"] == 0.0
    finally:
        db.close()
