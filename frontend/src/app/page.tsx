"use client";

import React, { useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Download,
  FileCode2,
  Flame,
  GitBranch,
  Layers,
  Network,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Target,
  Upload,
  Zap,
} from "lucide-react";
import { AttackGraphCanvas } from "@/components/AttackGraphCanvas";
import { RiskCharts } from "@/components/RiskCharts";
import {
  analyzeScenario,
  computeDrift,
  exportSarif,
  fetchHistory,
  fetchScenarios,
  ingestIaC,
  simulateBlastRadius,
  simulateRemediation,
} from "@/lib/api";
import type {
  AnalysisReport,
  BlastRadiusResult,
  DriftResult,
  RemediationSimResult,
  ScanRecord,
  ScenarioInfo,
} from "@/lib/types";

const SEVERITY_STYLES: Record<string, string> = {
  CRITICAL: "border-rose-500/40 bg-rose-500/15 text-rose-300",
  HIGH: "border-amber-500/40 bg-amber-500/15 text-amber-300",
  MEDIUM: "border-cyan-500/40 bg-cyan-500/15 text-cyan-300",
  LOW: "border-emerald-500/40 bg-emerald-500/15 text-emerald-300",
};

const SAMPLE_K8S_YAML = `apiVersion: v1
kind: Pod
metadata:
  name: public-api-gateway
  namespace: prod
spec:
  serviceAccountName: gateway-sa
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: prod-secrets-admin
rules:
  - apiGroups: [""]
    resources: ["secrets", "pods/exec"]
    verbs: ["get", "list", "*"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: bind-gateway-secrets
subjects:
  - kind: ServiceAccount
    name: gateway-sa
    namespace: prod
roleRef:
  kind: ClusterRole
  name: prod-secrets-admin
  apiGroup: rbac.authorization.k8s.io`;

const SAMPLE_TF_JSON = JSON.stringify(
  {
    resources: [
      {
        type: "aws_iam_role",
        name: "github_ci",
        values: {
          name: "github-ci-deployer",
          assume_role_policy: JSON.stringify({
            Version: "2012-10-17",
            Statement: [
              {
                Effect: "Allow",
                Principal: { Federated: "token.actions.githubusercontent.com" },
                Action: "sts:AssumeRoleWithWebIdentity",
              },
            ],
          }),
        },
      },
      {
        type: "aws_iam_policy",
        name: "broad_admin",
        values: {
          name: "ci-broad-passrole",
          policy: JSON.stringify({
            Version: "2012-10-17",
            Statement: [
              {
                Effect: "Allow",
                Action: ["iam:PassRole", "rds:*", "kms:Decrypt"],
                Resource: "*",
              },
            ],
          }),
        },
      },
      {
        type: "aws_iam_role_policy_attachment",
        name: "attach_ci",
        values: { role: "github-ci-deployer", policy_arn: "ci-broad-passrole" },
      },
      {
        type: "aws_db_instance",
        name: "prod_rds",
        values: { identifier: "prod-ledger-postgres" },
      },
    ],
  },
  null,
  2
);

export default function IAMGraphDashboard() {
  const [scenarios, setScenarios] = useState<ScenarioInfo[]>([]);
  const [selectedScenarioId, setSelectedScenarioId] = useState<string>("prod-aws-eks-breach");
  const [customEnv, setCustomEnv] = useState<Record<string, unknown> | null>(null);
  const [report, setReport] = useState<AnalysisReport | null>(null);
  const [selectedPathId, setSelectedPathId] = useState<string | null>(null);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [blastResult, setBlastResult] = useState<BlastRadiusResult | null>(null);
  const [removedEdgeIds, setRemovedEdgeIds] = useState<string[]>([]);
  const [remediationResult, setRemediationResult] = useState<RemediationSimResult | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  // IaC Studio state
  const [showIacStudio, setShowIacStudio] = useState<boolean>(false);
  const [iacFormat, setIacFormat] = useState<
    "k8s_yaml" | "terraform_json" | "terraform_hcl" | "aws_gaad_json" | "kubectl_json"
  >("k8s_yaml");
  const [iacContent, setIacContent] = useState<string>(SAMPLE_K8S_YAML);
  const [ingesting, setIngesting] = useState<boolean>(false);
  const [history, setHistory] = useState<ScanRecord[]>([]);
  const [drift, setDrift] = useState<DriftResult | null>(null);

  const refreshHistory = () => {
    fetchHistory(8)
      .then((records) => {
        setHistory(records);
        if (records.length >= 2) {
          computeDrift(records[1].id, records[0].id)
            .then((d) => setDrift(d))
            .catch(() => setDrift(null));
        }
      })
      .catch(() => {
        /* ignore if offline */
      });
  };

  useEffect(() => {
    fetchScenarios()
      .then((list) => setScenarios(list))
      .catch(() => {
        /* fallback handled by analyze call */
      });
  }, []);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(null);
    setCustomEnv(null);
    setRemovedEdgeIds([]);
    setRemediationResult(null);
    setBlastResult(null);
    setSelectedNodeId(null);

    analyzeScenario(selectedScenarioId)
      .then((res) => {
        if (!active) return;
        setReport(res);
        setSelectedPathId(res.attack_paths[0]?.id ?? null);
        refreshHistory();
      })
      .catch((err: Error) => {
        if (!active) return;
        setError(err.message);
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    return () => {
      active = false;
    };
  }, [selectedScenarioId]);

  const activeScenarioArg = customEnv ? null : selectedScenarioId;

  const handleNodeSelect = async (nodeId: string) => {
    setSelectedNodeId(nodeId);
    try {
      const res = await simulateBlastRadius(nodeId, activeScenarioArg, customEnv);
      setBlastResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Blast radius simulation failed");
    }
  };

  const applyEdgeRemediations = async (edgeIds: string[]) => {
    setRemovedEdgeIds(edgeIds);
    if (edgeIds.length === 0) {
      setRemediationResult(null);
      return;
    }
    try {
      const sim = await simulateRemediation(edgeIds, activeScenarioArg, customEnv);
      setRemediationResult(sim);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Remediation simulation failed");
    }
  };

  const handleToggleChokePoint = async (edgeId: string) => {
    const next = removedEdgeIds.includes(edgeId)
      ? removedEdgeIds.filter((id) => id !== edgeId)
      : [...removedEdgeIds, edgeId];
    await applyEdgeRemediations(next);
  };

  const handleIngestIaC = async () => {
    setIngesting(true);
    setError(null);
    try {
      const res = await ingestIaC(iacFormat, iacContent);
      setReport(res);
      setCustomEnv({
        id: res.scenario_id,
        name: res.scenario_name,
        description: res.description,
        nodes: res.nodes,
        edges: res.edges,
      });
      setSelectedPathId(res.attack_paths[0]?.id ?? null);
      setRemovedEdgeIds([]);
      setRemediationResult(null);
      setBlastResult(null);
      setSelectedNodeId(null);
      setShowIacStudio(false);
      refreshHistory();
    } catch (err) {
      setError(err instanceof Error ? err.message : "IaC ingestion failed");
    } finally {
      setIngesting(false);
    }
  };

  const handleDownloadSarif = async () => {
    try {
      const sarif = await exportSarif(activeScenarioArg, customEnv);
      const blob = new Blob([JSON.stringify(sarif, null, 2)], {
        type: "application/sarif+json",
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${report?.scenario_id ?? "iamgraph"}.sarif.json`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : "SARIF export failed");
    }
  };

  const displayedPaths = remediationResult
    ? remediationResult.remaining_attack_paths
    : (report?.attack_paths ?? []);

  const activePath = useMemo(() => {
    if (!displayedPaths.length) return null;
    return displayedPaths.find((p) => p.id === selectedPathId) ?? displayedPaths[0];
  }, [displayedPaths, selectedPathId]);

  const blastNodeSet = useMemo(() => {
    if (!blastResult) return new Set<string>();
    return new Set([blastResult.compromised_node, ...blastResult.reachable_nodes]);
  }, [blastResult]);

  const removedEdgeSet = useMemo(() => new Set(removedEdgeIds), [removedEdgeIds]);

  const nodeLabelMap = useMemo(() => {
    const map: Record<string, string> = {};
    for (const n of report?.nodes ?? []) {
      map[n.id] = n.label;
    }
    return map;
  }, [report]);

  return (
    <div className="min-h-screen bg-[#070b14] text-slate-100">
      {/* Top Header */}
      <header className="border-b border-slate-800/80 bg-[#0b1220]/90 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-6 py-4">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-cyan-500/30 bg-cyan-500/10 text-cyan-400">
              <Network className="h-5 w-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-lg font-bold tracking-tight text-white">IAMGraph</h1>
                <span className="rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 text-[11px] font-medium text-cyan-300">
                  v2.0 CNAPP / CIEM
                </span>
              </div>
              <p className="text-xs text-slate-400">
                AWS IAM &amp; Kubernetes RBAC Attack-Path Analyzer · Min-Cut Remediation · SARIF 2.1.0
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {(scenarios.length > 0
              ? scenarios
              : [
                  { id: "prod-aws-eks-breach", name: "AWS + EKS Hybrid", provider: "hybrid" },
                  { id: "cross-account-saas", name: "Cross-Account SaaS", provider: "aws" },
                  { id: "k8s-pod-escape", name: "K8s Pod Escape", provider: "kubernetes" },
                ]
            ).map((sc) => {
              const active = !customEnv && sc.id === selectedScenarioId;
              return (
                <button
                  key={sc.id}
                  onClick={() => setSelectedScenarioId(sc.id)}
                  className={`rounded-lg border px-3 py-1.5 text-xs font-medium transition ${
                    active
                      ? "border-cyan-400/60 bg-cyan-500/20 text-cyan-200"
                      : "border-slate-700/80 bg-slate-900/70 text-slate-300 hover:border-slate-600 hover:text-white"
                  }`}
                >
                  {sc.name}
                </button>
              );
            })}

            <button
              onClick={() => setShowIacStudio((v) => !v)}
              className={`flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-semibold transition ${
                showIacStudio || customEnv
                  ? "border-violet-400/60 bg-violet-500/20 text-violet-200"
                  : "border-slate-700 bg-slate-900 text-slate-200 hover:border-violet-400/50"
              }`}
            >
              <Upload className="h-3.5 w-3.5" />
              Ingest IaC
            </button>

            <button
              onClick={handleDownloadSarif}
              className="flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3 py-1.5 text-xs font-semibold text-emerald-200 transition hover:bg-emerald-500/25"
            >
              <Download className="h-3.5 w-3.5" />
              SARIF 2.1.0
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl space-y-6 px-6 py-6">
        {/* IaC Ingestion Studio */}
        {showIacStudio && (
          <section className="rounded-xl border border-violet-500/40 bg-[#0b1220] p-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="flex items-center gap-2 text-sm font-semibold text-violet-200">
                  <FileCode2 className="h-4 w-4 text-violet-400" />
                  IaC Ingestion Studio (Terraform Plan/Resource JSON &amp; Kubernetes RBAC YAML)
                </h2>
                <p className="mt-0.5 text-xs text-slate-400">
                  Paste raw Terraform JSON or multi-document Kubernetes YAML to compile a live identity attack graph.
                </p>
              </div>
              <div className="flex items-center gap-2">
                <button
                  onClick={() => {
                    setIacFormat("k8s_yaml");
                    setIacContent(SAMPLE_K8S_YAML);
                  }}
                  className={`rounded-md border px-2.5 py-1 text-xs font-medium ${
                    iacFormat === "k8s_yaml"
                      ? "border-violet-400 bg-violet-500/20 text-violet-200"
                      : "border-slate-700 text-slate-300"
                  }`}
                >
                  Kubernetes YAML
                </button>
                <button
                  onClick={() => {
                    setIacFormat("terraform_hcl");
                    setIacContent(
                      `resource "aws_iam_role" "ci_deployer" {\n  name = "hcl-ci-deployer"\n  assume_role_policy = <<EOF\n{\n  "Version": "2012-10-17",\n  "Statement": [{"Effect": "Allow", "Principal": {"Federated": "token.actions.githubusercontent.com"}, "Action": "sts:AssumeRoleWithWebIdentity"}]\n}\nEOF\n}\n\nresource "aws_iam_policy" "hcl_admin" {\n  name = "hcl-broad-policy"\n  policy = <<EOF\n{\n  "Version": "2012-10-17",\n  "Statement": [{"Effect": "Allow", "Action": ["iam:PassRole", "rds:*"], "Resource": "*"}]\n}\nEOF\n}\n\nresource "aws_iam_role_policy_attachment" "attach" {\n  role = "hcl-ci-deployer"\n  policy_arn = "hcl-broad-policy"\n}\n\nresource "aws_db_instance" "prod_db" {\n  identifier = "hcl-prod-postgres"\n}`
                    );
                  }}
                  className={`rounded-md border px-2.5 py-1 text-xs font-medium ${
                    iacFormat === "terraform_hcl"
                      ? "border-violet-400 bg-violet-500/20 text-violet-200"
                      : "border-slate-700 text-slate-300"
                  }`}
                >
                  Terraform HCL (.tf)
                </button>
                <button
                  onClick={() => {
                    setIacFormat("terraform_json");
                    setIacContent(SAMPLE_TF_JSON);
                  }}
                  className={`rounded-md border px-2.5 py-1 text-xs font-medium ${
                    iacFormat === "terraform_json"
                      ? "border-violet-400 bg-violet-500/20 text-violet-200"
                      : "border-slate-700 text-slate-300"
                  }`}
                >
                  Terraform JSON
                </button>
                <button
                  onClick={() => {
                    setIacFormat("aws_gaad_json");
                    setIacContent(
                      JSON.stringify(
                        {
                          UserDetailList: [
                            {
                              UserName: "legacy-ci-user",
                              UserPolicyList: [
                                {
                                  PolicyName: "InlineWildcard",
                                  PolicyDocument: {
                                    Version: "2012-10-17",
                                    Statement: [
                                      { Effect: "Allow", Action: ["iam:PassRole", "rds:*"], Resource: "*" },
                                    ],
                                  },
                                },
                              ],
                            },
                          ],
                          RoleDetailList: [],
                          Policies: [],
                        },
                        null,
                        2
                      )
                    );
                  }}
                  className={`rounded-md border px-2.5 py-1 text-xs font-medium ${
                    iacFormat === "aws_gaad_json"
                      ? "border-violet-400 bg-violet-500/20 text-violet-200"
                      : "border-slate-700 text-slate-300"
                  }`}
                >
                  AWS GAAD JSON
                </button>
                <button
                  onClick={() => {
                    setIacFormat("kubectl_json");
                    setIacContent(
                      JSON.stringify(
                        {
                          apiVersion: "v1",
                          kind: "List",
                          items: [
                            {
                              apiVersion: "v1",
                              kind: "Pod",
                              metadata: { name: "ingress-pod", namespace: "prod" },
                              spec: { serviceAccountName: "ingress-sa" },
                            },
                            {
                              apiVersion: "rbac.authorization.k8s.io/v1",
                              kind: "ClusterRoleBinding",
                              metadata: { name: "bind-ingress-admin" },
                              subjects: [{ kind: "ServiceAccount", name: "ingress-sa", namespace: "prod" }],
                              roleRef: { kind: "ClusterRole", name: "cluster-admin" },
                            },
                          ],
                        },
                        null,
                        2
                      )
                    );
                  }}
                  className={`rounded-md border px-2.5 py-1 text-xs font-medium ${
                    iacFormat === "kubectl_json"
                      ? "border-violet-400 bg-violet-500/20 text-violet-200"
                      : "border-slate-700 text-slate-300"
                  }`}
                >
                  kubectl JSON
                </button>
              </div>
            </div>

            <textarea
              value={iacContent}
              onChange={(e) => setIacContent(e.target.value)}
              rows={9}
              className="mt-3 w-full rounded-lg border border-slate-800 bg-[#070b14] p-3 font-mono text-xs text-slate-200 focus:border-violet-500 focus:outline-none"
            />

            <div className="mt-3 flex justify-end gap-2">
              <button
                onClick={() => setShowIacStudio(false)}
                className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
              >
                Cancel
              </button>
              <button
                onClick={handleIngestIaC}
                disabled={ingesting}
                className="rounded-lg border border-violet-400/60 bg-violet-500/25 px-4 py-1.5 text-xs font-semibold text-violet-100 hover:bg-violet-500/35 disabled:opacity-50"
              >
                {ingesting ? "Compiling Graph..." : "Compile & Analyze Graph"}
              </button>
            </div>
          </section>
        )}

        {error && (
          <div className="flex items-center justify-between rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-200">
            <div className="flex items-center gap-2">
              <AlertTriangle className="h-4 w-4 text-rose-400" />
              <span>{error}</span>
            </div>
            <button
              onClick={() => setSelectedScenarioId((s) => s)}
              className="flex items-center gap-1 rounded-md border border-rose-400/40 px-2.5 py-1 text-xs hover:bg-rose-500/20"
            >
              <RefreshCw className="h-3 w-3" /> Retry
            </button>
          </div>
        )}

        {/* KPI Cards */}
        <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <div className="rounded-xl border border-slate-800/80 bg-[#0b1220] p-4">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>Active Attack Paths</span>
              <ShieldAlert className="h-4 w-4 text-rose-400" />
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <span className="text-2xl font-bold text-white">
                {remediationResult
                  ? remediationResult.remaining_paths_count
                  : (report?.summary.attack_paths_count ?? "—")}
              </span>
              {remediationResult && (
                <span className="text-xs font-semibold text-emerald-400">
                  (-{remediationResult.reduction_pct}%)
                </span>
              )}
            </div>
            <p className="mt-1 text-xs text-slate-400">
              {report?.summary.critical_paths_count ?? 0} critical multi-hop chains
            </p>
          </div>

          <div className="rounded-xl border border-slate-800/80 bg-[#0b1220] p-4">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>Crown Jewels Exposed</span>
              <Target className="h-4 w-4 text-amber-400" />
            </div>
            <div className="mt-2 text-2xl font-bold text-white">
              {remediationResult
                ? remediationResult.remaining_crown_jewels_exposed
                : (report?.summary.crown_jewels_exposed ?? "—")}{" "}
              <span className="text-sm font-normal text-slate-400">
                / {report?.summary.total_crown_jewels ?? "—"}
              </span>
            </div>
            <p className="mt-1 text-xs text-slate-400">Databases, KMS keys &amp; signing secrets</p>
          </div>

          <div className="rounded-xl border border-slate-800/80 bg-[#0b1220] p-4">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>Min-Cut Optimal Fix</span>
              <Zap className="h-4 w-4 text-emerald-400" />
            </div>
            <div className="mt-2 text-2xl font-bold text-emerald-400">
              {report?.optimal_remediation
                ? `${report.optimal_remediation.edge_ids.length} edge(s)`
                : "—"}
            </div>
            <p className="mt-1 text-xs text-slate-400">
              Eliminates {report?.optimal_remediation?.reduction_pct ?? 0}% of attack paths
            </p>
          </div>

          <div className="rounded-xl border border-slate-800/80 bg-[#0b1220] p-4">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>Mean Principal Risk</span>
              <Activity className="h-4 w-4 text-cyan-400" />
            </div>
            <div className="mt-2 text-2xl font-bold text-white">
              {report ? report.summary.mean_risk_score : "—"}
              <span className="text-sm font-normal text-slate-400"> / 100</span>
            </div>
            <p className="mt-1 text-xs text-slate-400">
              Centrality + PageRank + IsolationForest
            </p>
          </div>
        </section>

        {/* Interactive Graph & Attack Path List */}
        <section className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          <div className="space-y-3 rounded-xl border border-slate-800/80 bg-[#0b1220] p-4 lg:col-span-8">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="flex items-center gap-2 text-sm font-semibold text-white">
                  <GitBranch className="h-4 w-4 text-cyan-400" />
                  {report?.scenario_name ?? "Identity Attack Graph"}
                </h2>
                <p className="text-xs text-slate-400">
                  Click any node to simulate its compromise blast radius. Red edges show the selected attack path; green dashed edges are remediated.
                </p>
              </div>
              {removedEdgeIds.length > 0 && (
                <button
                  onClick={() => applyEdgeRemediations([])}
                  className="rounded-md border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-1 text-xs font-medium text-emerald-300 hover:bg-emerald-500/20"
                >
                  Reset {removedEdgeIds.length} Remediation(s)
                </button>
              )}
            </div>

            {loading || !report ? (
              <div className="flex h-[390px] items-center justify-center rounded-xl border border-slate-800/60 bg-[#070b14] text-sm text-slate-400">
                Building identity graph &amp; running attack-path analysis...
              </div>
            ) : (
              <AttackGraphCanvas
                nodes={report.nodes}
                edges={report.edges}
                activePath={activePath}
                blastNodeIds={blastNodeSet}
                selectedNodeId={selectedNodeId}
                removedEdgeIds={removedEdgeSet}
                onSelectNode={handleNodeSelect}
              />
            )}

            {(report?.most_likely_breach || (report?.security_zones && report.security_zones.length > 0)) && (
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-[#070b14] px-3 py-2 text-xs">
                {report.most_likely_breach && (
                  <span className="text-slate-300">
                    <strong className="text-rose-300">Dijkstra Most-Likely Breach:</strong>{" "}
                    {report.most_likely_breach.node_ids
                      .map((id) => nodeLabelMap[id] ?? id)
                      .join(" → ")}{" "}
                    <span className="font-mono text-cyan-300">
                      (P={Math.round(report.most_likely_breach.joint_probability * 100)}%)
                    </span>
                  </span>
                )}
                {report.security_zones && report.security_zones.length > 0 && (
                  <span className="text-slate-400">
                    Graph Modularity Zones:{" "}
                    <strong className="text-slate-200">{report.security_zones.length}</strong>
                  </span>
                )}
              </div>
            )}
          </div>

          {/* Attack Paths Explorer */}
          <div className="flex flex-col rounded-xl border border-slate-800/80 bg-[#0b1220] p-4 lg:col-span-4">
            <h2 className="flex items-center gap-2 text-sm font-semibold text-white">
              <Layers className="h-4 w-4 text-rose-400" />
              Discovered Attack Paths ({displayedPaths.length})
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Ranked by hop count, wildcard permissions, and missing MFA.
            </p>

            <div className="mt-3 max-h-[360px] space-y-2.5 overflow-y-auto pr-1">
              {displayedPaths.length === 0 ? (
                <div className="flex flex-col items-center justify-center rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-6 text-center">
                  <ShieldCheck className="h-8 w-8 text-emerald-400" />
                  <p className="mt-2 text-sm font-semibold text-emerald-200">
                    All Attack Paths Eliminated
                  </p>
                  <p className="mt-1 text-xs text-emerald-300/80">
                    Selected choke-point remediations sever every route to crown jewels.
                  </p>
                </div>
              ) : (
                displayedPaths.map((path) => {
                  const isActive = activePath?.id === path.id;
                  return (
                    <button
                      key={path.id}
                      onClick={() => setSelectedPathId(path.id)}
                      className={`w-full rounded-lg border p-3 text-left transition ${
                        isActive
                          ? "border-rose-500/60 bg-rose-500/10"
                          : "border-slate-800 bg-[#070b14] hover:border-slate-700"
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span
                          className={`rounded border px-1.5 py-0.5 text-[10px] font-bold ${
                            SEVERITY_STYLES[path.severity]
                          }`}
                        >
                          {path.severity} · {path.risk_score}
                        </span>
                        <span className="text-[11px] text-slate-400">
                          {path.hops} hops
                          {path.compromise_probability !== undefined
                            ? ` · P=${Math.round(path.compromise_probability * 100)}%`
                            : ""}
                        </span>
                      </div>
                      <p className="mt-2 text-xs font-medium text-slate-200">
                        {path.node_ids.map((nid) => nodeLabelMap[nid] ?? nid).join(" → ")}
                      </p>
                      <p className="mt-1 text-[11px] text-slate-400">
                        {path.techniques.join(" · ")}
                      </p>
                    </button>
                  );
                })
              )}
            </div>
          </div>
        </section>

        {/* Choke-Point Remediation & Blast Radius */}
        <section className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          {/* Choke Points */}
          <div className="rounded-xl border border-slate-800/80 bg-[#0b1220] p-4 lg:col-span-6">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="flex items-center gap-2 text-sm font-semibold text-white">
                  <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                  Choke-Point Remediation Simulator
                </h2>
                <p className="mt-0.5 text-xs text-slate-400">
                  Toggle individual edges or apply the greedy minimum-cut bundle for 100% isolation.
                </p>
              </div>
              {report?.optimal_remediation && report.optimal_remediation.edge_ids.length > 0 && (
                <button
                  onClick={() =>
                    applyEdgeRemediations(report.optimal_remediation?.edge_ids ?? [])
                  }
                  className="rounded-md border border-emerald-400/50 bg-emerald-500/20 px-3 py-1.5 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/30"
                >
                  Apply Min-Cut ({report.optimal_remediation.edge_ids.length} edges)
                </button>
              )}
            </div>

            <div className="mt-3 space-y-2.5">
              {(report?.choke_points ?? []).slice(0, 5).map((cp) => {
                const applied = removedEdgeIds.includes(cp.edge_id);
                return (
                  <div
                    key={cp.edge_id}
                    className={`flex items-center justify-between gap-3 rounded-lg border p-3 ${
                      applied
                        ? "border-emerald-500/50 bg-emerald-500/10"
                        : "border-slate-800 bg-[#070b14]"
                    }`}
                  >
                    <div>
                      <p className="text-xs font-semibold text-slate-100">
                        {cp.remediation_title}
                      </p>
                      <p className="mt-0.5 text-[11px] text-slate-400">
                        {cp.remediation_summary}
                      </p>
                    </div>
                    <button
                      onClick={() => handleToggleChokePoint(cp.edge_id)}
                      className={`shrink-0 rounded-md border px-3 py-1.5 text-xs font-semibold transition ${
                        applied
                          ? "border-emerald-400/50 bg-emerald-500/20 text-emerald-200"
                          : "border-cyan-500/40 bg-cyan-500/15 text-cyan-200 hover:bg-cyan-500/25"
                      }`}
                    >
                      {applied ? "Applied ✓" : `Fix (-${cp.reduction_pct}%)`}
                    </button>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Blast Radius & ML Risk Chart */}
          <div className="space-y-4 rounded-xl border border-slate-800/80 bg-[#0b1220] p-4 lg:col-span-6">
            <div>
              <h2 className="text-sm font-semibold text-white">
                ML Principal Privilege &amp; IsolationForest Anomaly Scores
              </h2>
              <p className="text-xs text-slate-400">
                Combines graph betweenness centrality, PageRank influence, and unsupervised anomaly detection.
              </p>
            </div>

            {report && <RiskCharts principals={report.principal_risks} />}

            {blastResult && (
              <div className="rounded-lg border border-cyan-500/40 bg-cyan-500/10 p-3">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold text-cyan-200">
                    Blast Radius: {nodeLabelMap[blastResult.compromised_node] ?? blastResult.compromised_node}
                  </span>
                  <span className="rounded bg-cyan-500/20 px-2 py-0.5 text-xs font-bold text-cyan-200">
                    Score {blastResult.blast_radius_score} / 100
                  </span>
                </div>
                <p className="mt-1 text-xs text-slate-300">
                  Reaches {blastResult.reachable_nodes.length} downstream nodes and{" "}
                  {blastResult.reachable_crown_jewels.length} crown jewel(s):{" "}
                  {blastResult.reachable_crown_jewels
                    .map((id) => nodeLabelMap[id] ?? id)
                    .join(", ") || "None"}
                </p>
              </div>
            )}
          </div>
        </section>

        {/* Toxic Combinations & MITRE ATT&CK / CIS Benchmark */}
        <section className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          <div className="rounded-xl border border-slate-800/80 bg-[#0b1220] p-4 lg:col-span-6">
            <h2 className="flex items-center gap-2 text-sm font-semibold text-white">
              <Flame className="h-4 w-4 text-amber-400" />
              Toxic Combinations ({report?.toxic_combinations?.length ?? 0})
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Multi-factor risk chains combining entry exposure, wildcards, and missing guardrails.
            </p>
            <div className="mt-3 space-y-2.5">
              {(report?.toxic_combinations ?? []).slice(0, 4).map((tc) => (
                <div
                  key={tc.id}
                  className="rounded-lg border border-slate-800 bg-[#070b14] p-3"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-slate-100">{tc.title}</span>
                    <span
                      className={`rounded border px-1.5 py-0.5 text-[10px] font-bold ${
                        SEVERITY_STYLES[tc.severity]
                      }`}
                    >
                      {tc.severity} · {tc.risk_score}
                    </span>
                  </div>
                  <div className="mt-2 flex flex-wrap gap-1.5">
                    {tc.factors.map((f) => (
                      <span
                        key={f}
                        className="rounded border border-slate-700/80 bg-slate-900 px-2 py-0.5 text-[10px] text-slate-300"
                      >
                        {f}
                      </span>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="rounded-xl border border-slate-800/80 bg-[#0b1220] p-4 lg:col-span-6">
            <h2 className="flex items-center gap-2 text-sm font-semibold text-white">
              <ShieldAlert className="h-4 w-4 text-cyan-400" />
              MITRE ATT&amp;CK Cloud &amp; CIS Controls ({report?.mitre_findings?.length ?? 0})
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Mapped attack techniques and benchmark guardrails across discovered paths.
            </p>
            <div className="mt-3 space-y-2">
              {(report?.mitre_findings ?? []).slice(0, 5).map((mf) => (
                <div
                  key={mf.technique_id}
                  className="flex items-center justify-between gap-3 rounded-lg border border-slate-800 bg-[#070b14] p-3"
                >
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="rounded bg-cyan-500/15 px-1.5 py-0.5 font-mono text-[10px] font-bold text-cyan-300">
                        {mf.technique_id}
                      </span>
                      <span className="text-xs font-semibold text-slate-100">
                        {mf.technique_name}
                      </span>
                    </div>
                    <p className="mt-1 text-[11px] text-slate-400">
                      {mf.tactic} · {mf.cis_control}
                    </p>
                  </div>
                  <span className="shrink-0 rounded-md border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] font-semibold text-slate-300">
                    {mf.edge_count} edge(s)
                  </span>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* Policy Diff Viewer */}
        {remediationResult && remediationResult.policy_diffs.length > 0 && (
          <section className="rounded-xl border border-slate-800/80 bg-[#0b1220] p-4">
            <h2 className="text-sm font-semibold text-white">
              Generated Least-Privilege Policy Diffs ({remediationResult.policy_diffs.length})
            </h2>
            <div className="mt-3 space-y-4">
              {remediationResult.policy_diffs.map((diff) => (
                <div
                  key={diff.edge_id}
                  className="rounded-lg border border-slate-800 bg-[#070b14] p-4"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 className="text-xs font-semibold text-emerald-300">{diff.title}</h3>
                    <span className="rounded border border-slate-700 bg-slate-800 px-2 py-0.5 text-[10px] uppercase text-slate-300">
                      {diff.format}
                    </span>
                  </div>
                  <p className="mt-1 text-xs text-slate-400">{diff.explanation}</p>
                  <div className="mt-3 grid grid-cols-1 gap-3 md:grid-cols-2">
                    <div>
                      <div className="mb-1 text-[11px] font-semibold text-rose-300">
                        Before (Over-Privileged)
                      </div>
                      <pre className="max-h-56 overflow-auto rounded-lg border border-rose-500/20 bg-rose-950/20 p-3 text-[11px] text-rose-100">
                        {diff.before}
                      </pre>
                    </div>
                    <div>
                      <div className="mb-1 text-[11px] font-semibold text-emerald-300">
                        After (Least-Privilege Guardrail)
                      </div>
                      <pre className="max-h-56 overflow-auto rounded-lg border border-emerald-500/20 bg-emerald-950/20 p-3 text-[11px] text-emerald-100">
                        {diff.after}
                      </pre>
                    </div>
                  </div>
                  {(diff.terraform_hcl || diff.opa_rego) && (
                    <div className="mt-3 grid grid-cols-1 gap-3 md:grid-cols-2">
                      {diff.terraform_hcl && (
                        <div>
                          <div className="mb-1 text-[11px] font-semibold text-cyan-300">
                            Terraform HCL Patch
                          </div>
                          <pre className="max-h-48 overflow-auto rounded-lg border border-cyan-500/20 bg-cyan-950/20 p-3 text-[11px] text-cyan-100">
                            {diff.terraform_hcl}
                          </pre>
                        </div>
                      )}
                      {diff.opa_rego && (
                        <div>
                          <div className="mb-1 text-[11px] font-semibold text-violet-300">
                            OPA / Gatekeeper Rego Policy
                          </div>
                          <pre className="max-h-48 overflow-auto rounded-lg border border-violet-500/20 bg-violet-950/20 p-3 text-[11px] text-violet-100">
                            {diff.opa_rego}
                          </pre>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              ))}
            </div>
          </section>
        )}

        {/* Posture Drift & Scan History */}
        {history.length > 0 && (
          <section className="rounded-xl border border-slate-800/80 bg-[#0b1220] p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-semibold text-white">
                  Scan History &amp; Posture Drift ({history.length} recent snapshots)
                </h2>
                <p className="text-xs text-slate-400">
                  Persisted SQLite scan ledger comparing current posture against the previous scan.
                </p>
              </div>
              {drift && (
                <span
                  className={`rounded-md border px-2.5 py-1 text-xs font-bold ${
                    drift.status === "IMPROVED"
                      ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                      : drift.status === "REGRESSED"
                        ? "border-rose-500/40 bg-rose-500/15 text-rose-300"
                        : "border-slate-600 bg-slate-800 text-slate-200"
                  }`}
                >
                  Drift: {drift.status} ({drift.paths_delta >= 0 ? `+${drift.paths_delta}` : drift.paths_delta} paths,{" "}
                  {drift.risk_delta >= 0 ? `+${drift.risk_delta}` : drift.risk_delta} risk)
                </span>
              )}
            </div>
            <div className="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
              {history.slice(0, 4).map((item) => (
                <div
                  key={item.id}
                  className="rounded-lg border border-slate-800 bg-[#070b14] p-3 text-xs"
                >
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-[10px] text-cyan-300">{item.id}</span>
                    <span className="text-[10px] text-slate-400">
                      {item.attack_paths_count} paths
                    </span>
                  </div>
                  <p className="mt-1 truncate font-semibold text-slate-200">
                    {item.scenario_name}
                  </p>
                  <p className="mt-0.5 text-[11px] text-slate-400">
                    Mean Risk: {item.mean_risk_score} · Exposed CJ: {item.crown_jewels_exposed}
                  </p>
                </div>
              ))}
            </div>
          </section>
        )}
      </main>
    </div>
  );
}
