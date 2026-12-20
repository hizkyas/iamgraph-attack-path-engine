"""Least-privilege AWS IAM JSON & Kubernetes RBAC YAML policy diff generator."""

from __future__ import annotations

import json

import yaml

from app.models import GraphEdge, GraphNode, PolicyDiff


def generate_policy_diff(
    edge: GraphEdge,
    source_node: GraphNode,
    target_node: GraphNode,
) -> PolicyDiff:
    """Generate a before/after least-privilege policy diff for a remediable edge."""
    is_k8s = (
        source_node.provider == "kubernetes"
        or target_node.provider == "kubernetes"
        or "K8S" in edge.relation
        or "POD" in edge.relation
        or "ROLE_BINDING" in edge.relation
    )

    if is_k8s:
        before_doc = {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRoleBinding" if "CLUSTER" in edge.relation else "RoleBinding",
            "metadata": {"name": f"bind-{source_node.id}-to-{target_node.id}"},
            "subjects": [{"kind": "ServiceAccount", "name": source_node.label, "namespace": "prod"}],
            "roleRef": {
                "kind": "ClusterRole" if "CLUSTER" in edge.relation else "Role",
                "name": target_node.label,
                "apiGroup": "rbac.authorization.k8s.io",
            },
            "rules_effective": edge.actions or ["secrets/*", "pods/exec"],
        }
        after_doc = {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": {"name": f"least-priv-{source_node.id}", "namespace": "prod"},
            "subjects": [{"kind": "ServiceAccount", "name": source_node.label, "namespace": "prod"}],
            "roleRef": {
                "kind": "Role",
                "name": "scoped-configmap-reader",
                "apiGroup": "rbac.authorization.k8s.io",
            },
            "automountServiceAccountToken": False,
        }
        rego = (
            "package kubernetes.admission\n\n"
            f"deny[msg] {{\n"
            f"  input.request.kind.kind == \"{'ClusterRoleBinding' if 'CLUSTER' in edge.relation else 'RoleBinding'}\"\n"
            f"  input.request.object.roleRef.name == \"{target_node.label}\"\n"
            f"  msg := \"IAMGraph: Broad RBAC binding to {target_node.label} is blocked\"\n"
            "}"
        )
        tf_hcl = (
            f'resource "kubernetes_role_binding" "least_priv_{source_node.id.replace("-", "_")}" {{\n'
            f'  metadata {{\n    name      = "least-priv-{source_node.id}"\n    namespace = "prod"\n  }}\n'
            f'  role_ref {{\n    api_group = "rbac.authorization.k8s.io"\n    kind      = "Role"\n    name      = "scoped-configmap-reader"\n  }}\n'
            f'  subject {{\n    kind      = "ServiceAccount"\n    name      = "{source_node.label}"\n    namespace = "prod"\n  }}\n'
            "}"
        )
        return PolicyDiff(
            edge_id=edge.id,
            format="k8s_yaml",
            title=f"Restrict K8s RBAC: {source_node.label} -> {target_node.label}",
            before=yaml.safe_dump(before_doc, sort_keys=False),
            after=yaml.safe_dump(after_doc, sort_keys=False),
            terraform_hcl=tf_hcl,
            opa_rego=rego,
            explanation=(
                f"Replaces broad {edge.relation} binding ({', '.join(edge.actions)}) with a "
                f"namespace-scoped Role and disables automatic ServiceAccount token mounting."
            ),
        )

    # AWS IAM JSON policy diff
    before_iam = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": f"Permissive{edge.relation.title().replace('_', '')}",
                "Effect": "Allow",
                "Action": edge.actions or ["*"],
                "Resource": "*" if edge.wildcard else f"arn:aws:iam::111122223333:role/{target_node.label}",
            }
        ],
    }

    if edge.cross_account or "ASSUME" in edge.relation:
        after_iam = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "ScopedAssumeRoleWithGuardrails",
                    "Effect": "Allow",
                    "Action": "sts:AssumeRole",
                    "Resource": f"arn:aws:iam::111122223333:role/{target_node.label}",
                    "Condition": {
                        "Bool": {"aws:MultiFactorAuthPresent": "true"},
                        "StringEquals": {
                            "sts:ExternalId": "verified-tenant-external-id",
                            "token.actions.githubusercontent.com:sub": "repo:org/platform-infra:ref:refs/heads/main",
                        },
                    },
                }
            ],
        }
        explanation = (
            f"Enforces MFA, ExternalId, and exact OIDC branch/subject conditions on "
            f"{source_node.label} -> {target_node.label}, eliminating unauthenticated trust."
        )
    else:
        after_iam = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "DenyEscalationEdge",
                    "Effect": "Deny",
                    "Action": edge.actions or ["iam:PassRole"],
                    "Resource": f"arn:aws:iam::111122223333:role/{target_node.label}",
                    "Condition": {
                        "StringNotEquals": {"aws:PrincipalTag/env": "prod-approved"}
                    },
                }
            ],
        }
        explanation = (
            f"Explicitly scopes down {', '.join(edge.actions)} on {source_node.label} "
            f"and requires a verified PrincipalTag boundary to prevent lateral escalation."
        )

    after_json = json.dumps(after_iam, indent=2)
    tf_hcl = (
        f'resource "aws_iam_role_policy" "guardrail_{edge.id.replace("-", "_")}" {{\n'
        f'  name   = "iamgraph-least-priv-{edge.id}"\n'
        f'  role   = "{source_node.label}"\n'
        f'  policy = <<EOF\n{after_json}\nEOF\n'
        "}"
    )
    opa_rego = (
        "package terraform.aws.iam\n\n"
        "deny[msg] {\n"
        '  resource := input.resource_changes[_]\n'
        '  resource.type == "aws_iam_policy"\n'
        f'  contains(resource.change.after.policy, "\\"*\\"")\n'
        f'  msg := "IAMGraph: Wildcard policy on {source_node.label} violates least privilege"\n'
        "}"
    )
    return PolicyDiff(
        edge_id=edge.id,
        format="iam_json",
        title=f"Least-Privilege IAM: {source_node.label} -> {target_node.label}",
        before=json.dumps(before_iam, indent=2),
        after=after_json,
        terraform_hcl=tf_hcl,
        opa_rego=opa_rego,
        explanation=explanation,
    )
