import type {
  AnalysisReport,
  BlastRadiusResult,
  DriftResult,
  RemediationSimResult,
  ScanRecord,
  ScenarioInfo,
} from "./types";

const API_BASE =
  process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

async function postJson<T>(path: string, body: unknown): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`API ${res.status}: ${errText}`);
  }
  return res.json() as Promise<T>;
}

export async function fetchScenarios(): Promise<ScenarioInfo[]> {
  const res = await fetch(`${API_BASE}/api/v1/scenarios`);
  if (!res.ok) throw new Error(`Failed to fetch scenarios: ${res.status}`);
  return res.json() as Promise<ScenarioInfo[]>;
}

export async function analyzeScenario(
  scenarioId: string | null,
  customEnvironment: Record<string, unknown> | null = null
): Promise<AnalysisReport> {
  return postJson<AnalysisReport>("/api/v1/analyze", {
    scenario_id: scenarioId,
    custom_environment: customEnvironment,
  });
}

export async function simulateBlastRadius(
  nodeId: string,
  scenarioId: string | null,
  customEnvironment: Record<string, unknown> | null = null
): Promise<BlastRadiusResult> {
  return postJson<BlastRadiusResult>("/api/v1/blast-radius", {
    scenario_id: scenarioId,
    custom_environment: customEnvironment,
    node_id: nodeId,
  });
}

export async function simulateRemediation(
  removeEdgeIds: string[],
  scenarioId: string | null,
  customEnvironment: Record<string, unknown> | null = null
): Promise<RemediationSimResult> {
  return postJson<RemediationSimResult>("/api/v1/remediate", {
    scenario_id: scenarioId,
    custom_environment: customEnvironment,
    remove_edge_ids: removeEdgeIds,
  });
}

export async function ingestIaC(
  format: "terraform_json" | "terraform_hcl" | "k8s_yaml" | "aws_gaad_json" | "kubectl_json",
  content: string
): Promise<AnalysisReport> {
  return postJson<AnalysisReport>("/api/v1/ingest/iac", {
    format,
    content,
  });
}

export async function fetchHistory(limit = 10): Promise<ScanRecord[]> {
  const res = await fetch(`${API_BASE}/api/v1/history?limit=${limit}`);
  if (!res.ok) throw new Error(`Failed to fetch history: ${res.status}`);
  return res.json() as Promise<ScanRecord[]>;
}

export async function computeDrift(
  baselineScanId: string,
  currentScanId: string
): Promise<DriftResult> {
  return postJson<DriftResult>("/api/v1/drift", {
    baseline_scan_id: baselineScanId,
    current_scan_id: currentScanId,
  });
}

export async function exportSarif(
  scenarioId: string | null,
  customEnvironment: Record<string, unknown> | null = null
): Promise<Record<string, unknown>> {
  return postJson<Record<string, unknown>>("/api/v1/export/sarif", {
    scenario_id: scenarioId,
    custom_environment: customEnvironment,
  });
}
