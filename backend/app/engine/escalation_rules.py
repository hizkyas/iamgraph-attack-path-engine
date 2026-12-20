"""AWS IAM & Kubernetes RBAC escalation primitives, boundary evaluator, and Bayesian scoring."""

from __future__ import annotations

import math
from typing import Any

ESCALATION_PRIMITIVES: dict[str, dict[str, Any]] = {
    "iam:CreatePolicyVersion": {
        "id": "AWS-PRIV-01",
        "title": "Create New Default IAM Policy Version",
        "base_exploitability": 0.95,
        "mitre": "T1098.003",
    },
    "iam:PassRole": {
        "id": "AWS-PRIV-02",
        "title": "PassRole + Compute Execution Pivot",
        "base_exploitability": 0.88,
        "mitre": "T1098.003",
    },
    "iam:AttachRolePolicy": {
        "id": "AWS-PRIV-03",
        "title": "Attach Administrative Managed Policy",
        "base_exploitability": 0.94,
        "mitre": "T1098.003",
    },
    "iam:UpdateAssumeRolePolicy": {
        "id": "AWS-PRIV-04",
        "title": "Backdoor Role Trust Policy",
        "base_exploitability": 0.92,
        "mitre": "T1098.001",
    },
    "lambda:UpdateFunctionCode": {
        "id": "AWS-PRIV-05",
        "title": "Hijack Privileged Lambda Execution Role",
        "base_exploitability": 0.86,
        "mitre": "T1648",
    },
    "sts:AssumeRoleWithWebIdentity": {
        "id": "AWS-FED-01",
        "title": "Unscoped OIDC / IRSA Federation Trust",
        "base_exploitability": 0.82,
        "mitre": "T1550.001",
    },
    "sts:AssumeRole": {
        "id": "AWS-LAT-01",
        "title": "Cross-Account or Un-MFA'd Role Assumption",
        "base_exploitability": 0.78,
        "mitre": "T1078.004",
    },
    "pods/exec": {
        "id": "K8S-EXEC-01",
        "title": "Container Exec & ServiceAccount Token Theft",
        "base_exploitability": 0.90,
        "mitre": "T1609",
    },
    "secrets/get": {
        "id": "K8S-CRED-01",
        "title": "Kubernetes Secrets Enumeration",
        "base_exploitability": 0.91,
        "mitre": "T1552.007",
    },
    "clusterroles/bind": {
        "id": "K8S-PRIV-01",
        "title": "ClusterRoleBinding Privilege Escalation",
        "base_exploitability": 0.93,
        "mitre": "T1078",
    },
}


def evaluate_edge_exploitability(
    actions: list[str],
    *,
    wildcard: bool,
    mfa_required: bool,
    cross_account: bool,
    relation: str,
    source_meta: dict[str, Any] | None = None,
) -> tuple[float, float, list[str]]:
    """Compute Bayesian exploitability probability (0.05-0.99) and Dijkstra log-cost.

    Returns:
        (exploitability_prob, log_cost, matched_primitive_ids)
    """
    src_meta = source_meta or {}
    base = 0.65
    matched: list[str] = []

    for act in actions:
        for key, prim in ESCALATION_PRIMITIVES.items():
            if key.lower() in act.lower() or act == "*":
                base = max(base, float(prim["base_exploitability"]))
                if prim["id"] not in matched:
                    matched.append(prim["id"])

    if "IMDSV1" in relation or src_meta.get("imdsv1_enabled"):
        base = max(base, 0.89)
        matched.append("AWS-META-01")

    prob = base
    if wildcard:
        prob += 0.08
    if mfa_required:
        prob -= 0.38
    if cross_account and not wildcard:
        prob -= 0.08
    if src_meta.get("permission_boundary"):
        prob -= 0.25
    if src_meta.get("source_ip_restricted"):
        prob -= 0.20

    prob = round(max(0.05, min(0.99, prob)), 3)
    log_cost = round(-math.log(prob), 4)
    return prob, log_cost, matched


def compute_bayesian_path_likelihood(edge_probs: list[float]) -> float:
    """Joint compromise probability assuming conditional independence across hops."""
    if not edge_probs:
        return 0.0
    joint = 1.0
    for p in edge_probs:
        joint *= max(0.05, min(0.99, p))
    return round(joint, 4)
