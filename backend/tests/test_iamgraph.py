"""Unit and API integration tests for IAMGraph Attack-Path Engine."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_health_endpoint() -> None:
    resp = client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert data["service"] == "iamgraph-engine"


def test_list_scenarios() -> None:
    resp = client.get("/api/v1/scenarios")
    assert resp.status_code == 200
    scenarios = resp.json()
    ids = {s["id"] for s in scenarios}
    assert {"prod-aws-eks-breach", "cross-account-saas", "k8s-pod-escape"} <= ids


def test_analyze_all_builtin_scenarios() -> None:
    for sid in ("prod-aws-eks-breach", "cross-account-saas", "k8s-pod-escape"):
        resp = client.post("/api/v1/analyze", json={"scenario_id": sid})
        assert resp.status_code == 200
        report = resp.json()
        assert report["scenario_id"] == sid
        assert report["summary"]["attack_paths_count"] > 0
        assert report["summary"]["crown_jewels_exposed"] > 0
        assert len(report["choke_points"]) > 0
        for p in report["principal_risks"]:
            assert 0.0 <= p["privilege_score"] <= 100.0
            assert 0.0 <= p["anomaly_score"] <= 1.0


def test_blast_radius_simulation() -> None:
    resp = client.post(
        "/api/v1/blast-radius",
        json={"scenario_id": "prod-aws-eks-breach", "node_id": "ci-deployer-role"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["compromised_node"] == "ci-deployer-role"
    assert len(data["reachable_crown_jewels"]) >= 2
    assert data["blast_radius_score"] > 30.0
    assert len(data["paths_from_node"]) > 0


def test_blast_radius_missing_node_returns_404() -> None:
    resp = client.post(
        "/api/v1/blast-radius",
        json={"scenario_id": "prod-aws-eks-breach", "node_id": "nonexistent-node"},
    )
    assert resp.status_code == 404


def test_remediation_reduces_attack_paths_and_generates_diffs() -> None:
    analysis = client.post(
        "/api/v1/analyze", json={"scenario_id": "prod-aws-eks-breach"}
    ).json()
    top_choke = analysis["choke_points"][0]["edge_id"]
    orig_count = analysis["summary"]["attack_paths_count"]

    rem_resp = client.post(
        "/api/v1/remediate",
        json={
            "scenario_id": "prod-aws-eks-breach",
            "remove_edge_ids": [top_choke],
        },
    )
    assert rem_resp.status_code == 200
    rem = rem_resp.json()
    assert rem["original_paths_count"] == orig_count
    assert rem["remaining_paths_count"] < orig_count
    assert rem["reduction_pct"] > 0.0
    assert len(rem["policy_diffs"]) == 1
    assert rem["policy_diffs"][0]["format"] in ("iam_json", "k8s_yaml")


def test_k8s_remediation_generates_yaml_diff() -> None:
    rem_resp = client.post(
        "/api/v1/remediate",
        json={"scenario_id": "k8s-pod-escape", "remove_edge_ids": ["k2"]},
    )
    assert rem_resp.status_code == 200
    diffs = rem_resp.json()["policy_diffs"]
    assert len(diffs) == 1
    assert diffs[0]["format"] == "k8s_yaml"
    assert "RoleBinding" in diffs[0]["after"]


def test_custom_environment_analysis_and_validation() -> None:
    bad_resp = client.post("/api/v1/analyze", json={"custom_environment": {"foo": "bar"}})
    assert bad_resp.status_code == 422

    custom_env = {
        "id": "mini-lab",
        "name": "Mini IAM Lab",
        "nodes": [
            {
                "id": "u1",
                "label": "Dev User",
                "kind": "entry_point",
                "provider": "aws",
                "tier": 0,
                "is_entry_point": True,
            },
            {
                "id": "r1",
                "label": "Admin Role",
                "kind": "iam_role",
                "provider": "aws",
                "tier": 1,
            },
            {
                "id": "db1",
                "label": "Prod DB",
                "kind": "crown_jewel",
                "provider": "aws",
                "tier": 3,
                "is_crown_jewel": True,
            },
        ],
        "edges": [
            {
                "id": "ce1",
                "source": "u1",
                "target": "r1",
                "relation": "ASSUMES_ROLE",
                "weight": 1.0,
                "wildcard": True,
                "remediable": True,
            },
            {
                "id": "ce2",
                "source": "r1",
                "target": "db1",
                "relation": "RDS_ADMIN",
                "weight": 1.0,
                "remediable": False,
            },
        ],
    }
    ok_resp = client.post("/api/v1/analyze", json={"custom_environment": custom_env})
    assert ok_resp.status_code == 200
    data = ok_resp.json()
    assert data["summary"]["attack_paths_count"] == 1
    assert data["choke_points"][0]["edge_id"] == "ce1"
