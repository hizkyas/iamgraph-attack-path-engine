"""Unit and API integration tests for IAMGraph Attack-Path Engine v2.0."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from app.cli import main as cli_main
from app.main import app

client = TestClient(app)


def test_health_endpoint() -> None:
    resp = client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert data["service"] == "iamgraph-engine"
    assert data["version"] == "3.0.0"


def test_list_scenarios() -> None:
    resp = client.get("/api/v1/scenarios")
    assert resp.status_code == 200
    scenarios = resp.json()
    ids = {s["id"] for s in scenarios}
    assert {"prod-aws-eks-breach", "cross-account-saas", "k8s-pod-escape"} <= ids


def test_analyze_all_builtin_scenarios_with_v2_enrichments() -> None:
    for sid in ("prod-aws-eks-breach", "cross-account-saas", "k8s-pod-escape"):
        resp = client.post("/api/v1/analyze", json={"scenario_id": sid})
        assert resp.status_code == 200
        report = resp.json()
        assert report["scenario_id"] == sid
        assert report["summary"]["attack_paths_count"] > 0
        assert report["summary"]["crown_jewels_exposed"] > 0
        assert len(report["choke_points"]) > 0
        assert len(report["mitre_findings"]) > 0
        assert len(report["toxic_combinations"]) > 0
        assert report["optimal_remediation"] is not None
        assert report["optimal_remediation"]["reduction_pct"] > 0.0
        for p in report["principal_risks"]:
            assert 0.0 <= p["privilege_score"] <= 100.0
            assert 0.0 <= p["anomaly_score"] <= 1.0
            assert p["pagerank_score"] >= 0.0


def test_optimal_remediation_eliminates_paths() -> None:
    report = client.post("/api/v1/analyze", json={"scenario_id": "prod-aws-eks-breach"}).json()
    opt_edges = report["optimal_remediation"]["edge_ids"]
    rem = client.post(
        "/api/v1/remediate",
        json={"scenario_id": "prod-aws-eks-breach", "remove_edge_ids": opt_edges},
    ).json()
    assert rem["remaining_paths_count"] == 0
    assert rem["reduction_pct"] == 100.0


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
    assert "kubernetes_role_binding" in diffs[0]["terraform_hcl"]
    assert "package kubernetes.admission" in diffs[0]["opa_rego"]


def test_ingest_terraform_json_iac() -> None:
    tf_payload = {
        "resources": [
            {
                "type": "aws_iam_role",
                "name": "ci_role",
                "values": {
                    "name": "ci-deployer",
                    "assume_role_policy": json.dumps(
                        {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Principal": {"Federated": "token.actions.githubusercontent.com"},
                                    "Action": "sts:AssumeRoleWithWebIdentity",
                                }
                            ],
                        }
                    ),
                },
            },
            {
                "type": "aws_iam_policy",
                "name": "admin_pol",
                "values": {
                    "name": "broad-admin",
                    "policy": json.dumps(
                        {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Action": ["iam:PassRole", "rds:*"],
                                    "Resource": "*",
                                }
                            ],
                        }
                    ),
                },
            },
            {
                "type": "aws_iam_role_policy_attachment",
                "name": "attach",
                "values": {"role": "ci-deployer", "policy_arn": "broad-admin"},
            },
            {
                "type": "aws_db_instance",
                "name": "prod_db",
                "values": {"identifier": "prod-payments-rds"},
            },
        ]
    }
    resp = client.post(
        "/api/v1/ingest/iac",
        json={"format": "terraform_json", "content": json.dumps(tf_payload)},
    )
    assert resp.status_code == 200
    report = resp.json()
    assert report["scenario_id"] == "iac-terraform-scan"
    assert report["summary"]["attack_paths_count"] >= 1


def test_ingest_k8s_yaml_iac() -> None:
    k8s_yaml = """
apiVersion: v1
kind: Pod
metadata:
  name: api-gateway
  namespace: prod
spec:
  serviceAccountName: gateway-sa
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: secret-admin
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["get", "list"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: bind-gateway
subjects:
  - kind: ServiceAccount
    name: gateway-sa
    namespace: prod
roleRef:
  kind: ClusterRole
  name: secret-admin
  apiGroup: rbac.authorization.k8s.io
"""
    resp = client.post(
        "/api/v1/ingest/iac",
        json={"format": "k8s_yaml", "content": k8s_yaml},
    )
    assert resp.status_code == 200
    report = resp.json()
    assert report["scenario_id"] == "iac-k8s-scan"
    assert report["summary"]["attack_paths_count"] >= 1


def test_sarif_export_and_prometheus_metrics() -> None:
    sarif_resp = client.post(
        "/api/v1/export/sarif",
        json={"scenario_id": "prod-aws-eks-breach"},
    )
    assert sarif_resp.status_code == 200
    sarif = sarif_resp.json()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) > 0

    metrics_resp = client.get("/metrics")
    assert metrics_resp.status_code == 200
    assert "iamgraph_analyses_total" in metrics_resp.text
    assert "iamgraph_sarif_exports_total" in metrics_resp.text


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


def test_aws_gaad_and_kubectl_snapshot_ingestion() -> None:
    gaad = {
        "UserDetailList": [
            {
                "UserName": "legacy-deploy",
                "UserPolicyList": [
                    {
                        "PolicyName": "InlineAdmin",
                        "PolicyDocument": json.dumps(
                            {
                                "Version": "2012-10-17",
                                "Statement": [
                                    {"Effect": "Allow", "Action": "*", "Resource": "*"}
                                ],
                            }
                        ),
                    }
                ],
            }
        ],
        "RoleDetailList": [],
        "Policies": [],
    }
    resp = client.post(
        "/api/v1/ingest/iac",
        json={"format": "aws_gaad_json", "content": json.dumps(gaad)},
    )
    assert resp.status_code == 200
    assert resp.json()["summary"]["attack_paths_count"] >= 1

    kubectl_list = {
        "apiVersion": "v1",
        "kind": "List",
        "items": [
            {
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": "web-pod", "namespace": "prod"},
                "spec": {"serviceAccountName": "web-sa"},
            },
            {
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "ClusterRole",
                "metadata": {"name": "secret-reader"},
                "rules": [{"resources": ["secrets"], "verbs": ["get"]}],
            },
            {
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "ClusterRoleBinding",
                "metadata": {"name": "bind-web"},
                "subjects": [{"kind": "ServiceAccount", "name": "web-sa", "namespace": "prod"}],
                "roleRef": {"kind": "ClusterRole", "name": "secret-reader"},
            },
        ],
    }
    k_resp = client.post(
        "/api/v1/ingest/iac",
        json={"format": "kubectl_json", "content": json.dumps(kubectl_list)},
    )
    assert k_resp.status_code == 200
    assert k_resp.json()["summary"]["attack_paths_count"] >= 1


def test_history_and_posture_drift() -> None:
    client.post("/api/v1/analyze", json={"scenario_id": "k8s-pod-escape"})
    client.post("/api/v1/analyze", json={"scenario_id": "prod-aws-eks-breach"})
    hist = client.get("/api/v1/history?limit=5").json()
    assert len(hist) >= 2
    drift_resp = client.post(
        "/api/v1/drift",
        json={"baseline_scan_id": hist[1]["id"], "current_scan_id": hist[0]["id"]},
    )
    assert drift_resp.status_code == 200
    drift = drift_resp.json()
    assert drift["status"] in ("IMPROVED", "REGRESSED", "UNCHANGED")


def test_cli_pr_gate_and_sarif_output(tmp_path: Path) -> None:
    yaml_file = tmp_path / "rbac.yaml"
    yaml_file.write_text(
        """
apiVersion: v1
kind: Pod
metadata:
  name: cli-pod
  namespace: prod
spec:
  serviceAccountName: cli-sa
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: cli-bind
subjects:
  - kind: ServiceAccount
    name: cli-sa
    namespace: prod
roleRef:
  kind: ClusterRole
  name: cluster-admin
  apiGroup: rbac.authorization.k8s.io
""",
        encoding="utf-8",
    )
    sarif_out = tmp_path / "out.sarif.json"
    exit_code = cli_main(
        [
            "scan",
            "--format",
            "k8s_yaml",
            "--file",
            str(yaml_file),
            "--fail-on",
            "HIGH",
            "--sarif",
            str(sarif_out),
        ]
    )
    assert exit_code == 2
    assert sarif_out.exists()
    assert json.loads(sarif_out.read_text(encoding="utf-8"))["version"] == "2.1.0"


def test_dijkstra_breach_security_zones_and_multi_breach() -> None:
    report = client.post("/api/v1/analyze", json={"scenario_id": "prod-aws-eks-breach"}).json()
    assert report["most_likely_breach"] is not None
    assert 0.0 < report["most_likely_breach"]["joint_probability"] <= 1.0
    assert len(report["security_zones"]) >= 1
    assert all(0.0 <= p["compromise_probability"] <= 1.0 for p in report["attack_paths"])

    breach = client.post(
        "/api/v1/simulate/breach",
        json={
            "scenario_id": "prod-aws-eks-breach",
            "compromised_node_ids": ["ci-deployer-role", "dev-lambda-role"],
        },
    )
    assert breach.status_code == 200
    bdata = breach.json()
    assert bdata["combined_blast_score"] > 50.0
    assert len(bdata["reachable_crown_jewels"]) >= 2


def test_native_terraform_hcl_ingestion() -> None:
    tf_hcl = '''
resource "aws_iam_role" "ci_deployer" {
  name = "hcl-ci-deployer"
  assume_role_policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": { "Federated": "token.actions.githubusercontent.com" },
      "Action": "sts:AssumeRoleWithWebIdentity"
    }
  ]
}
EOF
}

resource "aws_iam_policy" "hcl_admin" {
  name = "hcl-broad-policy"
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["iam:PassRole", "rds:*"],
      "Resource": "*"
    }
  ]
}
EOF
}

resource "aws_iam_role_policy_attachment" "attach" {
  role       = "hcl-ci-deployer"
  policy_arn = "hcl-broad-policy"
}

resource "aws_db_instance" "prod_db" {
  identifier = "hcl-prod-postgres"
}
'''
    resp = client.post(
        "/api/v1/ingest/iac",
        json={"format": "terraform_hcl", "content": tf_hcl},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["scenario_id"] == "iac-terraform-hcl-scan"
    assert data["summary"]["attack_paths_count"] >= 1
