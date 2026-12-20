"""FastAPI application for IAMGraph Cloud & Kubernetes Attack-Path Analyzer."""

from __future__ import annotations

import json
from typing import Any

import yaml
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse

from app.engine.analyzer import (
    analyze_environment,
    simulate_blast_radius,
    simulate_remediation,
)
from app.engine.compliance import export_report_sarif
from app.engine.iac_parser import parse_k8s_yaml, parse_terraform_json
from app.engine.scenarios import SCENARIOS
from app.models import (
    AnalysisReport,
    AnalyzeRequest,
    BlastRadiusRequest,
    BlastRadiusResult,
    IaCIngestRequest,
    RemediateRequest,
    RemediationSimResult,
    ScenarioInfo,
)

app = FastAPI(
    title="IAMGraph Attack-Path Engine",
    description=(
        "Cloud IAM & Kubernetes RBAC attack-path analyzer, blast-radius simulator, "
        "minimum-cut choke-point remediation engine, and SARIF 2.1.0 exporter."
    ),
    version="2.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

METRICS_STATE: dict[str, int] = {
    "analyses_total": 0,
    "attack_paths_detected_total": 0,
    "iac_ingestions_total": 0,
    "sarif_exports_total": 0,
}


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
    return {"status": "ok", "service": "iamgraph-engine", "version": "2.0.0"}


@app.get("/metrics", response_class=PlainTextResponse)
def metrics() -> str:
    """Prometheus-compatible exposition metrics."""
    lines = [
        "# HELP iamgraph_analyses_total Total graph analyses executed",
        "# TYPE iamgraph_analyses_total counter",
        f"iamgraph_analyses_total {METRICS_STATE['analyses_total']}",
        "# HELP iamgraph_attack_paths_detected_total Total attack paths discovered",
        "# TYPE iamgraph_attack_paths_detected_total counter",
        f"iamgraph_attack_paths_detected_total {METRICS_STATE['attack_paths_detected_total']}",
        "# HELP iamgraph_iac_ingestions_total Total Terraform/K8s IaC manifests ingested",
        "# TYPE iamgraph_iac_ingestions_total counter",
        f"iamgraph_iac_ingestions_total {METRICS_STATE['iac_ingestions_total']}",
        "# HELP iamgraph_sarif_exports_total Total SARIF 2.1.0 reports exported",
        "# TYPE iamgraph_sarif_exports_total counter",
        f"iamgraph_sarif_exports_total {METRICS_STATE['sarif_exports_total']}",
    ]
    return "\n".join(lines) + "\n"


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
    report = analyze_environment(env)
    METRICS_STATE["analyses_total"] += 1
    METRICS_STATE["attack_paths_detected_total"] += report.summary.attack_paths_count
    return report


@app.post("/api/v1/ingest/iac", response_model=AnalysisReport)
def ingest_iac(req: IaCIngestRequest) -> AnalysisReport:
    """Compile Terraform JSON or Kubernetes RBAC YAML into an AnalysisReport."""
    if req.format == "terraform_json":
        try:
            payload = json.loads(req.content)
        except json.JSONDecodeError as exc:
            raise HTTPException(status_code=422, detail=f"Invalid Terraform JSON: {exc}") from exc
        if not isinstance(payload, dict):
            raise HTTPException(status_code=422, detail="Terraform JSON root must be an object")
        env = parse_terraform_json(payload)
    else:
        try:
            env = parse_k8s_yaml(req.content)
        except yaml.YAMLError as exc:
            raise HTTPException(status_code=422, detail=f"Invalid Kubernetes YAML: {exc}") from exc

    if not env.get("nodes"):
        raise HTTPException(
            status_code=422,
            detail="No supported IAM or Kubernetes RBAC resources found in payload",
        )

    report = analyze_environment(env)
    METRICS_STATE["iac_ingestions_total"] += 1
    METRICS_STATE["analyses_total"] += 1
    METRICS_STATE["attack_paths_detected_total"] += report.summary.attack_paths_count
    return report


@app.post("/api/v1/export/sarif")
def export_sarif(req: AnalyzeRequest) -> dict[str, Any]:
    """Export attack-path findings as a SARIF 2.1.0 JSON report."""
    env = _resolve_environment(req.scenario_id, req.custom_environment)
    report = analyze_environment(env)
    METRICS_STATE["sarif_exports_total"] += 1
    return export_report_sarif(report)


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
