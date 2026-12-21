from fastapi.testclient import TestClient

from app.main import app


def test_prometheus_metrics_include_posture_gauges_and_http_counters():
    with TestClient(app) as client:
        r = client.post("/api/v1/analyze", json={"scenario_id": "prod-aws-eks-breach"})
        assert r.status_code == 200

        rem = client.post("/api/v1/remediate", json={"scenario_id": "prod-aws-eks-breach", "remove_edge_ids": []})
        assert rem.status_code == 200

        m = client.get("/metrics")
        assert m.status_code == 200
        body = m.text
        assert "iamgraph_analyses_total" in body
        assert "iamgraph_critical_paths_last" in body
        assert "iamgraph_crown_jewels_exposed_last" in body
        assert "iamgraph_mean_risk_score_last" in body
        assert "iamgraph_remediations_simulated_total" in body
        assert 'iamgraph_http_requests_total{method="POST",path="/api/v1/analyze",status="200"}' in body
