"""MITRE ATT&CK Cloud mapping, Toxic Combination detection, and SARIF 2.1.0 export."""

from __future__ import annotations

from typing import Any

from app.models import (
    AnalysisReport,
    AttackPath,
    GraphEdge,
    GraphNode,
    MitreFinding,
    ToxicCombination,
)

RELATION_TO_MITRE: dict[str, dict[str, str]] = {
    "ASSUME_ROLE_WITH_WEB_IDENTITY": {
        "technique_id": "T1550.001",
        "technique_name": "Use Alternate Authentication Material: Application Access Token",
        "tactic": "Lateral Movement",
        "cis_control": "CIS AWS 1.16 (Scoped OIDC Trust)",
    },
    "ASSUME_ROLE_TRUST": {
        "technique_id": "T1078.004",
        "technique_name": "Valid Accounts: Cloud Accounts",
        "tactic": "Initial Access",
        "cis_control": "CIS AWS 1.10 (MFA & ExternalId)",
    },
    "ASSUMES_ROLE": {
        "technique_id": "T1078.004",
        "technique_name": "Valid Accounts: Cloud Accounts",
        "tactic": "Privilege Escalation",
        "cis_control": "CIS AWS 1.10 (Enforce MFA)",
    },
    "CROSS_ACCOUNT_ASSUME": {
        "technique_id": "T1199",
        "technique_name": "Trusted Relationship",
        "tactic": "Initial Access",
        "cis_control": "CIS AWS 1.20 (ExternalId Condition)",
    },
    "IAM_PASS_ROLE": {
        "technique_id": "T1098.003",
        "technique_name": "Account Manipulation: Additional Cloud Roles",
        "tactic": "Privilege Escalation",
        "cis_control": "CIS AWS 1.16 (No Wildcard PassRole)",
    },
    "ATTACH_ADMIN_POLICY": {
        "technique_id": "T1098.003",
        "technique_name": "Account Manipulation: Additional Cloud Roles",
        "tactic": "Persistence",
        "cis_control": "CIS AWS 1.16 (Least Privilege IAM)",
    },
    "IAM_POLICY_ESCALATION": {
        "technique_id": "T1098.003",
        "technique_name": "Account Manipulation: Additional Cloud Roles",
        "tactic": "Privilege Escalation",
        "cis_control": "CIS AWS 1.16 (No Administrative Policies)",
    },
    "IMDSV1_PIVOT": {
        "technique_id": "T1552.005",
        "technique_name": "Unsecured Credentials: Cloud Instance Metadata API",
        "tactic": "Credential Access",
        "cis_control": "CIS AWS 5.6 (Require IMDSv2)",
    },
    "K8S_CLUSTER_ROLE_BINDING": {
        "technique_id": "T1078",
        "technique_name": "Valid Accounts (Kubernetes ClusterRoleBinding)",
        "tactic": "Privilege Escalation",
        "cis_control": "CIS K8s 5.1.1 (Minimize cluster-admin)",
    },
    "ROLE_BINDING": {
        "technique_id": "T1552.007",
        "technique_name": "Unsecured Credentials: Container API",
        "tactic": "Credential Access",
        "cis_control": "CIS K8s 5.1.2 (Minimize Secrets Access)",
    },
    "POD_MOUNTS_SA_TOKEN": {
        "technique_id": "T1528",
        "technique_name": "Steal Application Access Token",
        "tactic": "Credential Access",
        "cis_control": "CIS K8s 5.1.6 (Disable automountServiceAccountToken)",
    },
    "POD_EXEC_LATERAL": {
        "technique_id": "T1609",
        "technique_name": "Container Administration Command",
        "tactic": "Execution",
        "cis_control": "CIS K8s 5.1.4 (Restrict pods/exec)",
    },
    "IRSA_OIDC_FEDERATION": {
        "technique_id": "T1550.001",
        "technique_name": "Application Access Token (EKS IRSA)",
        "tactic": "Lateral Movement",
        "cis_control": "CIS EKS 4.1 (Scope IRSA OIDC Subject)",
    },
    "READ_K8S_SECRET": {
        "technique_id": "T1552.007",
        "technique_name": "Unsecured Credentials: Kubernetes Secrets",
        "tactic": "Credential Access",
        "cis_control": "CIS K8s 5.1.2 (Secrets Least Privilege)",
    },
}


def map_mitre_findings(
    attack_paths: list[AttackPath],
    edges_map: dict[str, GraphEdge],
) -> list[MitreFinding]:
    """Aggregate unique MITRE ATT&CK Cloud & CIS Benchmark findings across attack paths."""
    counts: dict[str, int] = {}
    for path in attack_paths:
        for eid in path.edge_ids:
            edge = edges_map.get(eid)
            if not edge:
                continue
            counts[edge.relation] = counts.get(edge.relation, 0) + 1

    grouped: dict[str, MitreFinding] = {}
    for relation, hit_count in counts.items():
        meta = RELATION_TO_MITRE.get(
            relation,
            {
                "technique_id": "T1078.004",
                "technique_name": f"Cloud Escalation ({relation})",
                "tactic": "Privilege Escalation",
                "cis_control": "CIS Cloud IAM Least Privilege",
            },
        )
        tid = meta["technique_id"]
        if tid in grouped:
            grouped[tid].edge_count += hit_count
        else:
            grouped[tid] = MitreFinding(
                technique_id=tid,
                technique_name=meta["technique_name"],
                tactic=meta["tactic"],
                cis_control=meta["cis_control"],
                edge_count=hit_count,
            )

    findings = list(grouped.values())
    findings.sort(key=lambda f: f.edge_count, reverse=True)
    return findings


def detect_toxic_combinations(
    attack_paths: list[AttackPath],
    nodes_map: dict[str, GraphNode],
    edges_map: dict[str, GraphEdge],
) -> list[ToxicCombination]:
    """Identify high-severity multi-factor toxic combinations on active attack paths."""
    combos: list[ToxicCombination] = []
    seen_pairs: set[tuple[str, str]] = set()

    for path in attack_paths:
        pair = (path.entry_node, path.target_node)
        if pair in seen_pairs:
            continue

        entry = nodes_map.get(path.entry_node)
        target = nodes_map.get(path.target_node)
        if not entry or not target:
            continue

        path_edges = [edges_map[eid] for eid in path.edge_ids if eid in edges_map]
        has_wildcard = any(e.wildcard for e in path_edges)
        missing_mfa = any(not e.mfa_required for e in path_edges)
        has_cross_acct = any(e.cross_account for e in path_edges)
        has_imdsv1 = any(
            nodes_map.get(nid) and nodes_map[nid].metadata.get("imdsv1_enabled")
            for nid in path.node_ids
        )
        has_sa_mount = any(
            nodes_map.get(nid) and nodes_map[nid].metadata.get("automount_sa_token")
            for nid in path.node_ids
        )

        factors: list[str] = [f"Public/External Entry ({entry.label})"]
        if has_wildcard:
            factors.append("Wildcard IAM/RBAC Permissions")
        if missing_mfa:
            factors.append("Missing MFA / ExternalId Guardrail")
        if has_cross_acct:
            factors.append("Cross-Account / OIDC Federation")
        if has_imdsv1:
            factors.append("EC2 IMDSv1 Credential Exposure")
        if has_sa_mount:
            factors.append("Auto-Mounted K8s ServiceAccount Token")
        factors.append(f"Direct Path to {target.label} ({path.hops} hops)")

        if len(factors) >= 3:
            seen_pairs.add(pair)
            combos.append(
                ToxicCombination(
                    id=f"toxic-{len(combos) + 1}",
                    title=f"{entry.label} → {target.label}",
                    severity=path.severity,
                    risk_score=path.risk_score,
                    factors=factors,
                    affected_path_id=path.id,
                )
            )

    combos.sort(key=lambda c: c.risk_score, reverse=True)
    return combos[:8]


def export_report_sarif(report: AnalysisReport) -> dict[str, Any]:
    """Export an IAMGraph AnalysisReport as a deterministic SARIF 2.1.0 JSON document."""
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    ordered_paths = sorted(report.attack_paths, key=lambda p: (-p.risk_score, p.id, "->".join(p.node_ids)))
    for path in ordered_paths:
        rule_id = f"IAMGRAPH-{path.severity}"
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": f"CloudAttackPath{path.severity.title()}",
                "shortDescription": {
                    "text": f"{path.severity} multi-hop IAM/Kubernetes privilege escalation path"
                },
                "defaultConfiguration": {
                    "level": "error" if path.severity in ("CRITICAL", "HIGH") else "warning"
                },
                "properties": {"tags": ["security", "cloud-iam", "kubernetes", "ciem"]},
            }

        results.append(
            {
                "ruleId": rule_id,
                "level": "error" if path.severity in ("CRITICAL", "HIGH") else "warning",
                "message": {
                    "text": (
                        f"Attack path {path.id} (risk {path.risk_score}/100, {path.hops} hops): "
                        f"{' -> '.join(path.node_ids)} via {', '.join(path.techniques)}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": f"iamgraph://{report.scenario_id}/{path.entry_node}"
                            }
                        }
                    }
                ],
                "properties": {
                    "risk_score": path.risk_score,
                    "hops": path.hops,
                    "target_crown_jewel": path.target_node,
                },
            }
        )

    ordered_rules = [rules[k] for k in sorted(rules.keys())]
    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "IAMGraph Attack-Path Engine",
                        "version": "3.0.0",
                        "informationUri": "https://github.com/hizkyas/iamgraph-attack-path-engine",
                        "rules": ordered_rules,
                    }
                },
                "results": results,
            }
        ],
    }
