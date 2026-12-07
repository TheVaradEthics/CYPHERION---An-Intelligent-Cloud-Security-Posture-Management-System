"""Attack-path tests: demo scan produces >=2 paths, only from stored data."""
from tests.conftest import seed


def _scan_prod(client, headers):
    seed(client, headers)
    accounts = client.get("/api/v1/aws/accounts", headers=headers).json()
    prod = next(a for a in accounts if a["account_id"] == "123456789012")
    scan = client.post("/api/v1/scans", json={"account_id": prod["id"], "regions": []},
                       headers=headers)
    assert scan.status_code == 201
    return scan.json(), prod


def test_demo_scan_produces_at_least_two_attack_paths(client, admin_headers):
    _scan_prod(client, admin_headers)
    paths = client.get("/api/v1/attack-paths", headers=admin_headers).json()
    assert len(paths) >= 2, f"expected >=2 paths, got {len(paths)}"
    titles = [p["title"] for p in paths]
    assert any("without MFA" in t for t in titles)  # AP-5
    assert any("Public S3" in t for t in titles)  # AP-2
    assert any("Public EC2" in t for t in titles)  # AP-1
    for p in paths:
        assert p["severity"] in ("critical", "high", "medium", "low")
        assert 0 <= p["risk_score"] <= 100
        assert p["description"]
        roles = [n["details"]["role"] for n in p["nodes"]]
        assert roles[0] == "entry" and roles[-1] == "target"
        assert "intermediate" in roles
        # edges reference node orders within the same path
        orders = {n["order"] for n in p["nodes"]}
        for n in p["nodes"]:
            for edge in n["details"].get("edges", []):
                assert edge["to"] in orders


def test_paths_only_reference_stored_resources(client, admin_headers):
    _scan_prod(client, admin_headers)
    assets = client.get("/api/v1/assets?page_size=100", headers=admin_headers).json()["items"]
    stored_ids = {a["id"] for a in assets}
    stored_names = {a["name"] for a in assets}
    paths = client.get("/api/v1/attack-paths", headers=admin_headers).json()
    assert paths
    for p in paths:
        for n in p["nodes"]:
            if n["resource_id"] is not None:
                assert n["resource_id"] in stored_ids, f"node references unknown resource {n['resource_id']}"
            # node labels name a stored resource (or Internet/attacker/account)
            label = n["label"]
            assert any(name in label for name in stored_names) or \
                any(k in label for k in ("Internet", "Attacker", "account")), f"invented node: {label}"


def test_rerunning_scan_does_not_duplicate_paths(client, admin_headers):
    job, prod = _scan_prod(client, admin_headers)
    first = client.get("/api/v1/attack-paths", headers=admin_headers).json()
    client.post("/api/v1/scans", json={"account_id": prod["id"], "regions": []},
                headers=admin_headers)
    second = client.get("/api/v1/attack-paths", headers=admin_headers).json()
    assert len(second) == len(first)
    assert len({p["id"] for p in second}) == len(second)
