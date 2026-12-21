"""Synthetic traffic & posture-scan generator for live Grafana dashboards.

Usage:
    python loadtests/traffic_gen.py --url http://localhost:8000 --rounds 10 --delay 1.0
"""

from __future__ import annotations

import argparse
import os
import time

import httpx

SCENARIOS = [
    "prod-aws-eks-breach",
    "k8s-rbac-lateral-movement",
    "multi-cloud-oidc-pivot",
]


def run(url: str, rounds: int, delay: float, api_key: str) -> None:
    headers = {"X-API-Key": api_key} if api_key else {}
    base = url.rstrip("/")

    for i in range(rounds):
        sid = SCENARIOS[i % len(SCENARIOS)]
        with httpx.Client(timeout=10.0) as client:
            r1 = client.post(f"{base}/api/v1/analyze", json={"scenario_id": sid}, headers=headers)
            r1.raise_for_status()
            report = r1.json()

            if i % 2 == 0:
                client.post(f"{base}/api/v1/export/sarif", json={"scenario_id": sid}, headers=headers)

            choke_edges = [cp["edge_id"] for cp in report.get("choke_points", [])[:1]]
            if choke_edges:
                client.post(
                    f"{base}/api/v1/remediate",
                    json={"scenario_id": sid, "remove_edge_ids": choke_edges},
                    headers=headers,
                )

            print(
                f"[{i + 1}/{rounds}] scenario={sid} paths={report['summary']['attack_paths_count']} "
                f"critical={report['summary']['critical_paths_count']} mean_risk={report['summary']['mean_risk_score']}"
            )
        if i + 1 < rounds:
            time.sleep(delay)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--url", default="http://localhost:8000")
    p.add_argument("--rounds", type=int, default=12)
    p.add_argument("--delay", type=float, default=1.0)
    p.add_argument("--api-key", default=os.environ.get("IAMGRAPH_API_KEY", ""))
    args = p.parse_args()
    run(args.url, args.rounds, args.delay, args.api_key)
