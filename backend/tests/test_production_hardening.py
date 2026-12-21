import json
from pathlib import Path

from fastapi.testclient import TestClient

from app.cli import main as cli_main
from app.engine.analyzer import analyze_environment
from app.engine.compliance import export_report_sarif
from app.engine.scenarios import SCENARIOS
from app.main import app


def test_api_key_enforced_across_protected_endpoints(monkeypatch):
    monkeypatch.setenv("IAMGRAPH_API_KEY", "iamgraph-secret-key-1234")
    try:
        with TestClient(app) as client:
            assert client.get("/health").status_code == 200
            assert client.get("/api/v1/history").status_code == 401
            assert client.post("/api/v1/analyze", json={"scenario_id": "prod-aws-eks-breach"}).status_code == 401
            assert client.post("/api/v1/blast-radius", json={"scenario_id": "prod-aws-eks-breach", "node_id": "entry-internet"}).status_code == 401
            assert client.post("/api/v1/remediate", json={"scenario_id": "prod-aws-eks-breach", "remove_edge_ids": []}).status_code == 401

            headers = {"X-API-Key": "iamgraph-secret-key-1234"}
            assert client.get("/api/v1/history", headers=headers).status_code == 200
            assert client.post("/api/v1/analyze", json={"scenario_id": "prod-aws-eks-breach"}, headers=headers).status_code == 200
    finally:
        monkeypatch.delenv("IAMGRAPH_API_KEY", raising=False)


def test_malformed_custom_environment_and_oversized_iac_return_clean_errors():
    with TestClient(app) as client:
        # Invalid node tier (out of 0..3 bounds) should return 422, not 500
        bad_env = {
            "nodes": [{"id": "n1", "label": "N1", "kind": "iam_user", "provider": "aws", "tier": 99}],
            "edges": [],
        }
        r = client.post("/api/v1/analyze", json={"custom_environment": bad_env})
        assert r.status_code == 422

        # Oversized IaC payload returns 413
        huge = "a" * (2 * 1024 * 1024 + 100)
        r_huge = client.post("/api/v1/ingest/iac", json={"format": "terraform_hcl", "content": huge})
        assert r_huge.status_code == 413


def test_cli_supports_terraform_hcl_and_handles_missing_or_invalid_files(tmp_path: Path):
    # Missing file returns non-zero cleanly
    rc_missing = cli_main(["scan", "--format", "terraform_hcl", "--file", str(tmp_path / "nope.tf")])
    assert rc_missing == 1

    # Invalid JSON returns non-zero cleanly
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    rc_bad = cli_main(["scan", "--format", "terraform_json", "--file", str(bad_json)])
    assert rc_bad == 1

    # Valid Terraform HCL with SARIF output in nested directory
    tf_file = tmp_path / "iam.tf"
    tf_file.write_text(
        '''
resource "aws_iam_role" "ci_role" {
  name = "ci-deployer"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = { Federated = "token.actions.githubusercontent.com" }
      Action = "sts:AssumeRoleWithWebIdentity"
    }]
  })
}

resource "aws_iam_policy" "admin_policy" {
  name = "full-admin"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}

resource "aws_iam_role_policy_attachment" "attach" {
  role       = aws_iam_role.ci_role.name
  policy_arn = aws_iam_policy.admin_policy.arn
}
''',
        encoding="utf-8",
    )
    sarif_out = tmp_path / "nested" / "out.sarif.json"
    rc_ok = cli_main(
        ["scan", "--format", "terraform_hcl", "--file", str(tf_file), "--fail-on", "CRITICAL", "--sarif", str(sarif_out)]
    )
    assert rc_ok in (0, 2)
    assert sarif_out.is_file()
    sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"


def test_sarif_output_is_deterministic():
    report = analyze_environment(SCENARIOS["prod-aws-eks-breach"])
    s1 = json.dumps(export_report_sarif(report), sort_keys=True)
    s2 = json.dumps(export_report_sarif(report), sort_keys=True)
    assert s1 == s2
