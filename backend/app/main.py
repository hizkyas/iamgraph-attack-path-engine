"""FastAPI application for IAMGraph Cloud & Kubernetes Attack-Path Analyzer."""

from __future__ import annotations

import json
import os
import threading
from collections import defaultdict
from typing import Any

import yaml
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse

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

METRICS_LOCK = threading.Lock()
METRICS_STATE: dict[str, Any] = {
    "analyses_total": 0,
    "attack_paths_detected_total": 0,
    "iac_ingestions_total": 0,
    "sarif_exports_total": 0,
    "remediations_simulated_total": 0,
    "critical_paths_last": 0,
    "crown_jewels_exposed_last": 0,
    "mean_risk_score_last": 0.0,
}
HTTP_REQUESTS_TOTAL: dict[tuple[str, str, int], int] = defaultdict(int)


@app.middleware("http")
async def track_http_metrics(request: Request, call_next):
    response = await call_next(request)
    with METRICS_LOCK:
        HTTP_REQUESTS_TOTAL[(request.method, request.url.path, response.status_code)] += 1
    return response


def _record_report_metrics(report: AnalysisReport, *, is_iac: bool = False) -> None:
    with METRICS_LOCK:
        METRICS_STATE["analyses_total"] += 1
        METRICS_STATE["attack_paths_detected_total"] += report.summary.attack_paths_count
        METRICS_STATE["critical_paths_last"] = report.summary.critical_paths_count
        METRICS_STATE["crown_jewels_exposed_last"] = report.summary.crown_jewels_exposed
        METRICS_STATE["mean_risk_score_last"] = round(float(report.summary.mean_risk_score), 2)
        if is_iac:
            METRICS_STATE["iac_ingestions_total"] += 1


def verify_api_key(x_api_key: str | None = Header(default=None)) -> None:
    """Optional API-key guard enforced when IAMGRAPH_API_KEY is set."""
    expected = os.environ.get("IAMGRAPH_API_KEY")
    if expected and x_api_key != expected:
        raise HTTPException(status_code=401, detail="Invalid or missing X-API-Key")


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
    return {"status": "ok", "service": "iamgraph-engine", "version": "3.0.0"}


@app.get("/metrics", response_class=PlainTextResponse)
def metrics() -> str:
    """Prometheus-compatible exposition metrics."""
    with METRICS_LOCK:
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
            "# HELP iamgraph_remediations_simulated_total Total remediation simulations executed",
            "# TYPE iamgraph_remediations_simulated_total counter",
            f"iamgraph_remediations_simulated_total {METRICS_STATE['remediations_simulated_total']}",
            "# HELP iamgraph_critical_paths_last Critical attack paths in latest scan",
            "# TYPE iamgraph_critical_paths_last gauge",
            f"iamgraph_critical_paths_last {METRICS_STATE['critical_paths_last']}",
            "# HELP iamgraph_crown_jewels_exposed_last Crown jewels exposed in latest scan",
            "# TYPE iamgraph_crown_jewels_exposed_last gauge",
            f"iamgraph_crown_jewels_exposed_last {METRICS_STATE['crown_jewels_exposed_last']}",
            "# HELP iamgraph_mean_risk_score_last Mean risk score (0-100) in latest scan",
            "# TYPE iamgraph_mean_risk_score_last gauge",
            f"iamgraph_mean_risk_score_last {METRICS_STATE['mean_risk_score_last']}",
            "# HELP iamgraph_http_requests_total Total HTTP requests by method, path, and status",
            "# TYPE iamgraph_http_requests_total counter",
        ]
        for (method, path, code), count in sorted(HTTP_REQUESTS_TOTAL.items()):
            lines.append(
                f'iamgraph_http_requests_total{{method="{method}",path="{path}",status="{code}"}} {count}'
            )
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
    report = analyze_environment(env)
    save_scan(report)
    _record_report_metrics(report)
    return report


@app.post(
    "/api/v1/ingest/iac",
    response_model=AnalysisReport,
    dependencies=[Depends(verify_api_key)],
)
def ingest_iac(req: IaCIngestRequest) -> AnalysisReport:
    """Compile Terraform JSON/HCL, K8s YAML, AWS GAAD JSON, or kubectl JSON."""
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
    _record_report_metrics(report, is_iac=True)
    return report


@app.post("/api/v1/export/sarif", dependencies=[Depends(verify_api_key)])
def export_sarif(req: AnalyzeRequest) -> dict[str, Any]:
    """Export attack-path findings as a SARIF 2.1.0 JSON report."""
    env = _resolve_environment(req.scenario_id, req.custom_environment)
    report = analyze_environment(env)
    with METRICS_LOCK:
        METRICS_STATE["sarif_exports_total"] += 1
    return export_report_sarif(report)


@app.get("/api/v1/history", response_model=list[ScanRecord])
def scan_history(limit: int = 15) -> list[ScanRecord]:
    """Return recent persisted scan snapshots."""
    return list_scans(limit=limit)


@app.post("/api/v1/drift", response_model=DriftResult)
def posture_drift(req: DriftRequest) -> DriftResult:
    """Compare two persisted scan snapshots for posture regression or improvement."""
    try:
        return compute_drift(req.baseline_scan_id, req.current_scan_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/v1/blast-radius", response_model=BlastRadiusResult)
def blast_radius(req: BlastRadiusRequest) -> BlastRadiusResult:
    """Simulate compromise of a single node and return its blast radius."""
    env = _resolve_environment(req.scenario_id, req.custom_environment)
    try:
        return simulate_blast_radius(env, req.node_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/v1/simulate/breach", response_model=MultiBreachResult)
def multi_breach(req: MultiBreachRequest) -> MultiBreachResult:
    """Simulate simultaneous compromise of multiple nodes and lateral movement."""
    env = _resolve_environment(req.scenario_id, req.custom_environment)
    try:
        return simulate_multi_node_breach(env, req.compromised_node_ids)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/v1/remediate", response_model=RemediationSimResult)
def remediate(req: RemediateRequest) -> RemediationSimResult:
    """Simulate removing choke-point edges and return least-privilege policy diffs."""
    env = _resolve_environment(req.scenario_id, req.custom_environment)
    with METRICS_LOCK:
        METRICS_STATE["remediations_simulated_total"] += 1
    return simulate_remediation(env, req.remove_edge_ids)
