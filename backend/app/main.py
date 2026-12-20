"""FastAPI application for IAMGraph Cloud & Kubernetes Attack-Path Analyzer."""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from app.engine.analyzer import (
    analyze_environment,
    simulate_blast_radius,
    simulate_remediation,
)
from app.engine.scenarios import SCENARIOS
from app.models import (
    AnalysisReport,
    AnalyzeRequest,
    BlastRadiusRequest,
    BlastRadiusResult,
    RemediateRequest,
    RemediationSimResult,
    ScenarioInfo,
)

app = FastAPI(
    title="IAMGraph Attack-Path Engine",
    description=(
        "Cloud IAM & Kubernetes RBAC attack-path analyzer, blast-radius simulator, "
        "and choke-point remediation engine."
    ),
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def _resolve_environment(
    scenario_id: str | None,
    custom_environment: dict[str, Any] | None,
) -> dict[str, Any]:
    if custom_environment is not None:
        if "nodes" not in custom_environment or "edges" not in custom_environment:
            raise HTTPException(
                status_code=422,
                detail="custom_environment must include 'nodes' and 'edges' lists",
            )
        return custom_environment
    sid = scenario_id or "prod-aws-eks-breach"
    if sid not in SCENARIOS:
        raise HTTPException(status_code=404, detail=f"Scenario '{sid}' not found")
    return SCENARIOS[sid]


@app.get("/health")
def health() -> dict[str, str]:
    """Liveness check endpoint."""
    return {"status": "ok", "service": "iamgraph-engine", "version": "1.0.0"}


@app.get("/api/v1/scenarios", response_model=list[ScenarioInfo])
def list_scenarios() -> list[ScenarioInfo]:
    """Return built-in multi-cloud and Kubernetes attack-path scenarios."""
    return [
        ScenarioInfo(
            id=s["id"],
            name=s["name"],
            description=s["description"],
            provider=s["provider"],
            highlights=s["highlights"],
        )
        for s in SCENARIOS.values()
    ]


@app.post("/api/v1/analyze", response_model=AnalysisReport)
def analyze(req: AnalyzeRequest) -> AnalysisReport:
    """Analyze a built-in scenario or custom IAM/K8s graph environment."""
    env = _resolve_environment(req.scenario_id, req.custom_environment)
    return analyze_environment(env)


@app.post("/api/v1/blast-radius", response_model=BlastRadiusResult)
def blast_radius(req: BlastRadiusRequest) -> BlastRadiusResult:
    """Simulate compromise of a single node and return its blast radius."""
    env = _resolve_environment(req.scenario_id, req.custom_environment)
    try:
        return simulate_blast_radius(env, req.node_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/v1/remediate", response_model=RemediationSimResult)
def remediate(req: RemediateRequest) -> RemediationSimResult:
    """Simulate removing choke-point edges and return least-privilege policy diffs."""
    env = _resolve_environment(req.scenario_id, req.custom_environment)
    return simulate_remediation(env, req.remove_edge_ids)
