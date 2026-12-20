export type Provider = "aws" | "kubernetes" | "hybrid";
export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

export interface GraphNode {
  id: string;
  label: string;
  kind: string;
  provider: Provider;
  tier: number;
  privilege_score: number;
  anomaly_score: number;
  is_entry_point: boolean;
  is_crown_jewel: boolean;
  metadata: Record<string, unknown>;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  relation: string;
  weight: number;
  actions: string[];
  mfa_required: boolean;
  wildcard: boolean;
  cross_account: boolean;
  remediable: boolean;
}

export interface AttackPath {
  id: string;
  entry_node: string;
  target_node: string;
  hops: number;
  node_ids: string[];
  edge_ids: string[];
  total_weight: number;
  risk_score: number;
  compromise_probability?: number;
  severity: Severity;
  techniques: string[];
}

export interface ChokePoint {
  edge_id: string;
  source: string;
  target: string;
  relation: string;
  paths_broken: number;
  total_paths: number;
  reduction_pct: number;
  remediation_title: string;
  remediation_summary: string;
}

export interface PolicyDiff {
  edge_id: string;
  format: "iam_json" | "k8s_yaml";
  title: string;
  before: string;
  after: string;
  terraform_hcl?: string;
  opa_rego?: string;
  explanation: string;
}

export interface ScanRecord {
  id: string;
  scenario_id: string;
  scenario_name: string;
  created_at: string;
  attack_paths_count: number;
  critical_paths_count: number;
  crown_jewels_exposed: number;
  mean_risk_score: number;
}

export interface DriftResult {
  baseline_scan_id: string;
  current_scan_id: string;
  status: "IMPROVED" | "REGRESSED" | "UNCHANGED";
  paths_delta: number;
  risk_delta: number;
  new_paths: string[];
  resolved_paths: string[];
}

export interface PrincipalRisk {
  node_id: string;
  label: string;
  kind: string;
  provider: Provider;
  privilege_score: number;
  anomaly_score: number;
  pagerank_score?: number;
  blast_radius_count: number;
  reachable_crown_jewels: number;
  risk_factors: string[];
}

export interface MitreFinding {
  technique_id: string;
  technique_name: string;
  tactic: string;
  cis_control: string;
  edge_count: number;
}

export interface ToxicCombination {
  id: string;
  title: string;
  severity: Severity;
  risk_score: number;
  factors: string[];
  affected_path_id: string;
}

export interface OptimalRemediationSet {
  edge_ids: string[];
  paths_eliminated: number;
  total_paths: number;
  reduction_pct: number;
  summary: string;
}

export interface AnalysisSummary {
  total_nodes: number;
  total_edges: number;
  attack_paths_count: number;
  critical_paths_count: number;
  crown_jewels_exposed: number;
  total_crown_jewels: number;
  top_choke_point_reduction_pct: number;
  mean_risk_score: number;
}

export interface SecurityZone {
  zone_id: string;
  node_ids: string[];
  contains_entry: boolean;
  contains_crown_jewel: boolean;
  cross_zone_edges: number;
}

export interface MostLikelyBreachPath {
  entry_node: string;
  target_node: string;
  node_ids: string[];
  edge_ids: string[];
  joint_probability: number;
  total_log_cost: number;
}

export interface AnalysisReport {
  scenario_id: string;
  scenario_name: string;
  description: string;
  summary: AnalysisSummary;
  nodes: GraphNode[];
  edges: GraphEdge[];
  attack_paths: AttackPath[];
  choke_points: ChokePoint[];
  principal_risks: PrincipalRisk[];
  mitre_findings?: MitreFinding[];
  toxic_combinations?: ToxicCombination[];
  optimal_remediation?: OptimalRemediationSet | null;
  security_zones?: SecurityZone[];
  most_likely_breach?: MostLikelyBreachPath | null;
}

export interface ScenarioInfo {
  id: string;
  name: string;
  description: string;
  provider: Provider;
  highlights: string[];
}

export interface BlastRadiusResult {
  compromised_node: string;
  reachable_nodes: string[];
  reachable_crown_jewels: string[];
  blast_radius_score: number;
  paths_from_node: AttackPath[];
}

export interface RemediationSimResult {
  removed_edge_ids: string[];
  original_paths_count: number;
  remaining_paths_count: number;
  reduction_pct: number;
  remaining_crown_jewels_exposed: number;
  remaining_attack_paths: AttackPath[];
  policy_diffs: PolicyDiff[];
}
