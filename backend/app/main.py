"""FastAPI application for IAMGraph Cloud & Kubernetes Attack-Path Analyzer."""

from __future__ import annotations

import hmac
import json
import os
from typing import Any

import yaml
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse
from pydantic import ValidationError

from app.engine.analyzer import (
    analyze_environment,
    simulate_blast_radius,
    simulate_multi_node_breach,
    simulate_remediation,
)
from app.engine.compliance import export_report_sarif
from app.engine.iac_parser import (
    parse_aws_gaad_json,
    parse_k8s_yaml,
    parse_kubectl_json,
    parse_terraform_hcl,
    parse_terraform_json,
)
from app.engine.scenarios import SCENARIOS
from app.models import (
    AnalysisReport,
    AnalyzeRequest,
    BlastRadiusRequest,
    BlastRadiusResult,
    DriftRequest,
    DriftResult,
    IaCIngestRequest,
    MultiBreachRequest,
    MultiBreachResult,
    RemediateRequest,
    RemediationSimResult,
    ScanRecord,
    ScenarioInfo,
)
from app.storage import compute_drift, list_scans, save_scan

app = FastAPI(
    title="IAMGraph Attack-Path Engine",
    description=(
        "Cloud IAM & Kubernetes RBAC attack-path analyzer, blast-radius simulator, "
        "minimum-cut remediation, posture drift tracking, and SARIF 2.1.0 exporter."
    ),
    version="3.0.0",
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


MAX_IAC_BYTES = int(os.environ.get("IAMGRAPH_MAX_IAC_BYTES", str(2 * 1024 * 1024)))
MAX_CUSTOM_NODES = int(os.environ.get("IAMGRAPH_MAX_NODES", "2000"))
MAX_CUSTOM_EDGES = int(os.environ.get("IAMGRAPH_MAX_EDGES", "10000"))


def verify_api_key(x_api_key: str | None = Header(default=None)) -> None:
    """Optional API-key guard enforced when IAMGRAPH_API_KEY is set."""
    expected = os.environ.get("IAMGRAPH_API_KEY", "").strip()
    if expected and (not x_api_key or not hmac.compare_digest(x_api_key, expected)):
        raise HTTPException(status_code=401, detail="Invalid or missing X-API-Key")


def _resolve_environment(
    scenario_id: str | None,
    custom_environment: dict[str, Any] | None,
) -> dict[str, Any]:
    if custom_environment is not None:
        nodes = custom_environment.get("nodes")
        edges = custom_environment.get("edges")
        if not isinstance(nodes, list) or not isinstance(edges, list):
            raise HTTPException(
                status_code=422,
                detail="custom_environment must include 'nodes' and 'edges' lists",
            )
        if len(nodes) > MAX_CUSTOM_NODES or len(edges) > MAX_CUSTOM_EDGES:
            raise HTTPException(
                status_code=413,
                detail=f"custom_environment exceeds limits ({MAX_CUSTOM_NODES} nodes, {MAX_CUSTOM_EDGES} edges)",
            )
        return custom_environment
    sid = scenario_id or "prod-aws-eks-breach"
    if sid not in SCENARIOS:
        raise HTTPException(status_code=404, detail=f"Scenario '{sid}' not found")
    return SCENARIOS[sid]


def _run_analysis(env: dict[str, Any]) -> AnalysisReport:
    try:
        return analyze_environment(env)
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail=f"Invalid graph schema: {exc.errors()[0]['msg']}") from exc


@app.get("/health")
def health() -> dict[str, str]:
    """Liveness check endpoint."""
    return {"status": "ok", "service": "iamgraph-engine", "version": "3.0.0"}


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
        "# HELP iamgraph_iac_ingestions_total Total Terraform/K8s/Cloud snapshots ingested",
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


@app.post(
    "/api/v1/analyze",
    response_model=AnalysisReport,
    dependencies=[Depends(verify_api_key)],
)
def analyze(req: AnalyzeRequest) -> AnalysisReport:
    """Analyze a built-in scenario or custom IAM/K8s graph environment."""
    env = _resolve_environment(req.scenario_id, req.custom_environment)
    report = _run_analysis(env)
    save_scan(report)
    METRICS_STATE["analyses_total"] += 1
    METRICS_STATE["attack_paths_detected_total"] += report.summary.attack_paths_count
    return report


@app.post(
    "/api/v1/ingest/iac",
    response_model=AnalysisReport,
    dependencies=[Depends(verify_api_key)],
)
def ingest_iac(req: IaCIngestRequest) -> AnalysisReport:
    """Compile Terraform JSON/HCL, K8s YAML, AWS GAAD JSON, or kubectl JSON."""
    if len(req.content.encode("utf-8", errors="replace")) > MAX_IAC_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"IaC payload exceeds {MAX_IAC_BYTES} byte limit",
        )
    if req.format == "k8s_yaml":
        try:
            env = parse_k8s_yaml(req.content)
        except yaml.YAMLError as exc:
            raise HTTPException(status_code=422, detail=f"Invalid Kubernetes YAML: {exc}") from exc
    elif req.format == "terraform_hcl":
        env = parse_terraform_hcl(req.content)
    else:
        try:
            payload = json.loads(req.content)
        except json.JSONDecodeError as exc:
            raise HTTPException(status_code=422, detail=f"Invalid JSON payload: {exc}") from exc
        if not isinstance(payload, dict):
            raise HTTPException(status_code=422, detail="JSON root must be an object")

        if req.format == "terraform_json":
            env = parse_terraform_json(payload)
        elif req.format == "aws_gaad_json":
            env = parse_aws_gaad_json(payload)
        else:
            env = parse_kubectl_json(payload)

    if not env.get("nodes"):
        raise HTTPException(
            status_code=422,
            detail="No supported IAM or Kubernetes RBAC resources found in payload",
        )

    report = analyze_environment(env)
    save_scan(report)
    METRICS_STATE["iac_ingestions_total"] += 1
    METRICS_STATE["analyses_total"] += 1
    METRICS_STATE["attack_paths_detected_total"] += report.summary.attack_paths_count
    return report


@app.post("/api/v1/export/sarif", dependencies=[Depends(verify_api_key)])
def export_sarif(req: AnalyzeRequest) -> dict[str, Any]:
    """Export attack-path findings as a SARIF 2.1.0 JSON report."""
    env = _resolve_environment(req.scenario_id, req.custom_environment)
    report = analyze_environment(env)
    METRICS_STATE["sarif_exports_total"] += 1
    return export_report_sarif(report)


@app.get("/api/v1/history", response_model=list[ScanRecord], dependencies=[Depends(verify_api_key)])
def scan_history(limit: int = 15) -> list[ScanRecord]:
    """Return recent persisted scan snapshots."""
    return list_scans(limit=max(1, min(limit, 100)))


@app.post("/api/v1/drift", response_model=DriftResult, dependencies=[Depends(verify_api_key)])
def posture_drift(req: DriftRequest) -> DriftResult:
    """Compare two persisted scan snapshots for posture regression or improvement."""
    try:
        return compute_drift(req.baseline_scan_id, req.current_scan_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/v1/blast-radius", response_model=BlastRadiusResult, dependencies=[Depends(verify_api_key)])
def blast_radius(req: BlastRadiusRequest) -> BlastRadiusResult:
    """Simulate compromise of a single node and return its blast radius."""
    env = _resolve_environment(req.scenario_id, req.custom_environment)
    try:
        return simulate_blast_radius(env, req.node_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/v1/simulate/breach", response_model=MultiBreachResult, dependencies=[Depends(verify_api_key)])
def multi_breach(req: MultiBreachRequest) -> MultiBreachResult:
    """Simulate simultaneous compromise of multiple nodes and lateral movement."""
    env = _resolve_environment(req.scenario_id, req.custom_environment)
    try:
        return simulate_multi_node_breach(env, req.compromised_node_ids)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/v1/remediate", response_model=RemediationSimResult, dependencies=[Depends(verify_api_key)])
def remediate(req: RemediateRequest) -> RemediationSimResult:
    """Simulate removing choke-point edges and return least-privilege policy diffs."""
    env = _resolve_environment(req.scenario_id, req.custom_environment)
    return simulate_remediation(env, req.remove_edge_ids)
