"""Pydantic schemas for IAMGraph API requests and responses."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

NodeKind = Literal[
    "entry_point",
    "iam_user",
    "iam_role",
    "k8s_sa",
    "k8s_pod",
    "policy",
    "resource",
    "crown_jewel",
]
Provider = Literal["aws", "kubernetes", "hybrid"]
Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]


class GraphNode(BaseModel):
    """Represents an identity, workload, policy, or cloud resource node."""

    id: str
    label: str
    kind: NodeKind
    provider: Provider
    tier: int = Field(ge=0, le=3)
    privilege_score: float = Field(default=0.0, ge=0.0, le=100.0)
    anomaly_score: float = Field(default=0.0, ge=0.0, le=1.0)
    is_entry_point: bool = False
    is_crown_jewel: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)


class GraphEdge(BaseModel):
    """Represents a directed permission, trust, or binding edge."""

    id: str
    source: str
    target: str
    relation: str
    weight: float = Field(default=1.0, gt=0.0)
    actions: list[str] = Field(default_factory=list)
    mfa_required: bool = False
    wildcard: bool = False
    cross_account: bool = False
    remediable: bool = True
    exploitability_prob: float = Field(default=0.75, ge=0.0, le=1.0)
    log_cost: float = Field(default=0.28, ge=0.0)
    primitives: list[str] = Field(default_factory=list)


class AttackPath(BaseModel):
    """A multi-hop escalation path from an entry point to a crown jewel."""

    id: str
    entry_node: str
    target_node: str
    hops: int
    node_ids: list[str]
    edge_ids: list[str]
    total_weight: float
    risk_score: float = Field(ge=0.0, le=100.0)
    compromise_probability: float = Field(default=0.0, ge=0.0, le=1.0)
    severity: Severity
    techniques: list[str] = Field(default_factory=list)


class ChokePoint(BaseModel):
    """An edge whose removal eliminates the highest share of attack paths."""

    edge_id: str
    source: str
    target: str
    relation: str
    paths_broken: int
    total_paths: int
    reduction_pct: float = Field(ge=0.0, le=100.0)
    remediation_title: str
    remediation_summary: str


class PolicyDiff(BaseModel):
    """Before/after least-privilege IAM JSON or Kubernetes YAML policy diff."""

    edge_id: str
    format: Literal["iam_json", "k8s_yaml"]
    title: str
    before: str
    after: str
    terraform_hcl: str = ""
    opa_rego: str = ""
    explanation: str


class PrincipalRisk(BaseModel):
    """ML-scored privilege and anomaly breakdown for a principal or workload."""

    node_id: str
    label: str
    kind: NodeKind
    provider: Provider
    privilege_score: float
    anomaly_score: float
    pagerank_score: float = 0.0
    blast_radius_count: int
    reachable_crown_jewels: int
    risk_factors: list[str]


class MitreFinding(BaseModel):
    """MITRE ATT&CK for Cloud/Containers & CIS Benchmark mapping."""

    technique_id: str
    technique_name: str
    tactic: str
    cis_control: str
    edge_count: int


class ToxicCombination(BaseModel):
    """Multi-factor toxic combination exposing a crown jewel."""

    id: str
    title: str
    severity: Severity
    risk_score: float
    factors: list[str]
    affected_path_id: str


class OptimalRemediationSet(BaseModel):
    """Minimum-cut greedy set-cover remediation bundle for 100% isolation."""

    edge_ids: list[str]
    paths_eliminated: int
    total_paths: int
    reduction_pct: float
    summary: str


class SecurityZone(BaseModel):
    """Graph modularity community representing a segmented blast zone."""

    zone_id: str
    node_ids: list[str]
    contains_entry: bool
    contains_crown_jewel: bool
    cross_zone_edges: int


class MostLikelyBreachPath(BaseModel):
    """Dijkstra-solved highest-likelihood breach path (-log exploitability)."""

    entry_node: str
    target_node: str
    node_ids: list[str]
    edge_ids: list[str]
    joint_probability: float
    total_log_cost: float


class MultiBreachRequest(BaseModel):
    """Simulate simultaneous compromise of multiple identities or workloads."""

    scenario_id: str | None = "prod-aws-eks-breach"
    custom_environment: dict[str, Any] | None = None
    compromised_node_ids: list[str] = Field(default_factory=list)


class MultiBreachResult(BaseModel):
    """Combined blast radius and reachable crown jewels across multiple compromised nodes."""

    compromised_nodes: list[str]
    total_reachable_nodes: int
    reachable_crown_jewels: list[str]
    combined_blast_score: float
    max_compromise_probability: float
    attack_paths: list[AttackPath]


class AnalysisSummary(BaseModel):
    """High-level posture metrics for an environment."""

    total_nodes: int
    total_edges: int
    attack_paths_count: int
    critical_paths_count: int
    crown_jewels_exposed: int
    total_crown_jewels: int
    top_choke_point_reduction_pct: float
    mean_risk_score: float


class AnalysisReport(BaseModel):
    """Full attack-path analysis output for a cloud/K8s environment."""

    scenario_id: str
    scenario_name: str
    description: str
    summary: AnalysisSummary
    nodes: list[GraphNode]
    edges: list[GraphEdge]
    attack_paths: list[AttackPath]
    choke_points: list[ChokePoint]
    principal_risks: list[PrincipalRisk]
    mitre_findings: list[MitreFinding] = Field(default_factory=list)
    toxic_combinations: list[ToxicCombination] = Field(default_factory=list)
    optimal_remediation: OptimalRemediationSet | None = None
    security_zones: list[SecurityZone] = Field(default_factory=list)
    most_likely_breach: MostLikelyBreachPath | None = None


class IaCIngestRequest(BaseModel):
    """Request to compile Terraform JSON/HCL, K8s YAML, or Cloud CLI snapshots."""

    format: Literal[
        "terraform_json",
        "terraform_hcl",
        "k8s_yaml",
        "aws_gaad_json",
        "kubectl_json",
    ]
    content: str


class ScanRecord(BaseModel):
    """Persisted scan snapshot metadata."""

    id: str
    scenario_id: str
    scenario_name: str
    created_at: str
    attack_paths_count: int
    critical_paths_count: int
    crown_jewels_exposed: int
    mean_risk_score: float


class DriftRequest(BaseModel):
    """Request to diff two persisted scan snapshots."""

    baseline_scan_id: str
    current_scan_id: str


class DriftResult(BaseModel):
    """Posture drift comparison between two scan snapshots."""

    baseline_scan_id: str
    current_scan_id: str
    status: Literal["IMPROVED", "REGRESSED", "UNCHANGED"]
    paths_delta: int
    risk_delta: float
    new_paths: list[str]
    resolved_paths: list[str]


class ScenarioInfo(BaseModel):
    """Metadata for a built-in cloud/Kubernetes scenario."""

    id: str
    name: str
    description: str
    provider: Provider
    highlights: list[str]


class AnalyzeRequest(BaseModel):
    """Request to analyze a built-in scenario or custom environment payload."""

    scenario_id: str | None = "prod-aws-eks-breach"
    custom_environment: dict[str, Any] | None = None


class BlastRadiusRequest(BaseModel):
    """Request to compute blast radius from a compromised node."""

    scenario_id: str | None = "prod-aws-eks-breach"
    custom_environment: dict[str, Any] | None = None
    node_id: str


class BlastRadiusResult(BaseModel):
    """Blast radius simulation output for a compromised node."""

    compromised_node: str
    reachable_nodes: list[str]
    reachable_crown_jewels: list[str]
    blast_radius_score: float
    paths_from_node: list[AttackPath]


class RemediateRequest(BaseModel):
    """Request to simulate removing one or more choke-point edges."""

    scenario_id: str | None = "prod-aws-eks-breach"
    custom_environment: dict[str, Any] | None = None
    remove_edge_ids: list[str] = Field(default_factory=list)


class RemediationSimResult(BaseModel):
    """Impact of applying least-privilege remediations."""

    removed_edge_ids: list[str]
    original_paths_count: int
    remaining_paths_count: int
    reduction_pct: float
    remaining_crown_jewels_exposed: int
    remaining_attack_paths: list[AttackPath]
    policy_diffs: list[PolicyDiff]
