"""Parsers for Terraform JSON and Kubernetes RBAC YAML into IAMGraph environments."""

from __future__ import annotations

import json
import re
from typing import Any

import yaml

ESCALATION_ACTIONS = {
    "iam:PassRole",
    "iam:AttachRolePolicy",
    "iam:PutRolePolicy",
    "iam:CreatePolicyVersion",
    "sts:AssumeRole",
    "sts:AssumeRoleWithWebIdentity",
    "ec2:RunInstances",
    "lambda:UpdateFunctionCode",
    "*",
}

CROWN_JEWEL_SERVICES = ("rds", "secretsmanager", "kms", "s3", "dynamodb")


def _slug(value: str) -> str:
    return (
        value.strip()
        .lower()
        .replace(":", "-")
        .replace("/", "-")
        .replace("_", "-")
        .replace(" ", "-")
    )


def _ensure_node(
    nodes: dict[str, dict[str, Any]],
    node_id: str,
    label: str,
    kind: str,
    provider: str,
    tier: int,
    *,
    is_entry_point: bool = False,
    is_crown_jewel: bool = False,
    metadata: dict[str, Any] | None = None,
) -> None:
    if node_id not in nodes:
        nodes[node_id] = {
            "id": node_id,
            "label": label,
            "kind": kind,
            "provider": provider,
            "tier": tier,
            "is_entry_point": is_entry_point,
            "is_crown_jewel": is_crown_jewel,
            "metadata": metadata or {},
        }


def _parse_policy_doc(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            loaded = json.loads(raw)
            return loaded if isinstance(loaded, dict) else {}
        except json.JSONDecodeError:
            return {}
    return {}


def parse_terraform_json(payload: dict[str, Any]) -> dict[str, Any]:
    """Compile Terraform plan/state JSON or resource list into an IAMGraph environment."""
    resources: list[dict[str, Any]] = []
    if isinstance(payload.get("resources"), list):
        resources = payload["resources"]
    elif isinstance(payload.get("resource_changes"), list):
        for rc in payload["resource_changes"]:
            after = (rc.get("change") or {}).get("after") or {}
            resources.append(
                {
                    "type": rc.get("type", ""),
                    "name": rc.get("name", ""),
                    "values": after,
                }
            )
    elif isinstance(payload.get("planned_values"), dict):
        root = payload["planned_values"].get("root_module") or {}
        resources = root.get("resources") or []

    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []
    edge_idx = 1

    roles: dict[str, dict[str, Any]] = {}
    policies: dict[str, dict[str, Any]] = {}
    attachments: list[tuple[str, str]] = []

    for res in resources:
        rtype = res.get("type", "")
        rname = res.get("name", "unnamed")
        vals = res.get("values") or res.get("attributes") or res

        if rtype == "aws_iam_role":
            role_name = vals.get("name") or rname
            rid = f"role-{_slug(role_name)}"
            roles[role_name] = vals
            _ensure_node(
                nodes,
                rid,
                role_name,
                "iam_role",
                "aws",
                1,
                metadata={"terraform_type": rtype},
            )
            trust = _parse_policy_doc(vals.get("assume_role_policy"))
            for stmt in trust.get("Statement", []):
                if stmt.get("Effect") != "Allow":
                    continue
                principal = stmt.get("Principal") or {}
                condition = stmt.get("Condition") or {}
                has_mfa = "aws:MultiFactorAuthPresent" in json.dumps(condition)
                has_ext = "sts:ExternalId" in json.dumps(condition)
                principals_list: list[str] = []
                for pval in (
                    list(principal.values())
                    if isinstance(principal, dict)
                    else [principal]
                ):
                    if isinstance(pval, list):
                        principals_list.extend(str(x) for x in pval)
                    else:
                        principals_list.append(str(pval))

                for p_str in principals_list:
                    pid = f"entry-{_slug(p_str)}"
                    _ensure_node(
                        nodes,
                        pid,
                        p_str.split("/")[-1] or p_str,
                        "entry_point",
                        "aws",
                        0,
                        is_entry_point=True,
                        metadata={"principal": p_str},
                    )
                    edges.append(
                        {
                            "id": f"tf-e{edge_idx}",
                            "source": pid,
                            "target": rid,
                            "relation": "ASSUME_ROLE_TRUST",
                            "weight": 1.1,
                            "actions": [str(stmt.get("Action", "sts:AssumeRole"))],
                            "mfa_required": has_mfa,
                            "wildcard": ("*" in p_str) or not has_ext,
                            "cross_account": "arn:aws:iam::" in p_str or "oidc" in p_str.lower(),
                            "remediable": True,
                        }
                    )
                    edge_idx += 1

        elif rtype == "aws_iam_policy":
            pname = vals.get("name") or rname
            policies[pname] = _parse_policy_doc(vals.get("policy"))

        elif rtype == "aws_iam_role_policy_attachment":
            role_ref = str(vals.get("role", "")).split("/")[-1]
            pol_ref = str(vals.get("policy_arn", vals.get("policy", ""))).split("/")[-1]
            if role_ref and pol_ref:
                attachments.append((role_ref, pol_ref))

        elif rtype in ("aws_db_instance", "aws_kms_key", "aws_secretsmanager_secret", "aws_s3_bucket"):
            res_name = vals.get("identifier") or vals.get("bucket") or vals.get("name") or rname
            cj_id = f"cj-{_slug(str(res_name))}"
            _ensure_node(
                nodes,
                cj_id,
                str(res_name),
                "crown_jewel",
                "aws",
                3,
                is_crown_jewel=True,
                metadata={"terraform_type": rtype},
            )

    # Wire attached policies to escalation or crown-jewel edges
    for role_name, pol_name in attachments:
        rid = f"role-{_slug(role_name)}"
        _ensure_node(nodes, rid, role_name, "iam_role", "aws", 1)
        doc = policies.get(pol_name, {})
        statements = doc.get("Statement", [])
        if not statements and "Admin" in pol_name:
            statements = [{"Effect": "Allow", "Action": ["*"], "Resource": "*"}]

        for stmt in statements:
            if stmt.get("Effect") != "Allow":
                continue
            actions = stmt.get("Action", [])
            if isinstance(actions, str):
                actions = [actions]
            res_raw = stmt.get("Resource", "*")
            is_wildcard = res_raw == "*" or any("*" in str(a) for a in actions)

            # Lateral role escalation edge
            if any(a in ESCALATION_ACTIONS or a.endswith(":*") for a in actions):
                pivot_id = f"role-priv-{_slug(pol_name)}"
                _ensure_node(nodes, pivot_id, f"Priv:{pol_name}", "iam_role", "aws", 2)
                edges.append(
                    {
                        "id": f"tf-e{edge_idx}",
                        "source": rid,
                        "target": pivot_id,
                        "relation": "IAM_POLICY_ESCALATION",
                        "weight": 1.0,
                        "actions": actions[:5],
                        "mfa_required": False,
                        "wildcard": is_wildcard,
                        "cross_account": False,
                        "remediable": True,
                    }
                )
                edge_idx += 1
                source_for_cj = pivot_id
            else:
                source_for_cj = rid

            # Crown jewel reachability
            cj_nodes = [n for n in nodes.values() if n["is_crown_jewel"]]
            if not cj_nodes and any(
                any(svc in str(a).lower() for svc in CROWN_JEWEL_SERVICES) or a == "*"
                for a in actions
            ):
                default_cj = "cj-prod-data-store"
                _ensure_node(
                    nodes,
                    default_cj,
                    "Prod Data & Secrets",
                    "crown_jewel",
                    "aws",
                    3,
                    is_crown_jewel=True,
                )
                cj_nodes = [nodes[default_cj]]

            for cj in cj_nodes:
                if is_wildcard or any(
                    any(svc in str(a).lower() for svc in CROWN_JEWEL_SERVICES) for a in actions
                ):
                    edges.append(
                        {
                            "id": f"tf-e{edge_idx}",
                            "source": source_for_cj,
                            "target": cj["id"],
                            "relation": "DATA_PLANE_ACCESS",
                            "weight": 0.9,
                            "actions": actions[:5],
                            "mfa_required": False,
                            "wildcard": is_wildcard,
                            "cross_account": False,
                            "remediable": True,
                        }
                    )
                    edge_idx += 1

    return {
        "id": "iac-terraform-scan",
        "name": "Ingested Terraform IAM Posture",
        "description": "Compiled from Terraform IAM roles, trust policies, and resource definitions.",
        "provider": "aws",
        "nodes": list(nodes.values()),
        "edges": edges,
    }


def parse_k8s_yaml(yaml_text: str) -> dict[str, Any]:
    """Compile multi-document Kubernetes RBAC YAML into an IAMGraph environment."""
    docs = [d for d in yaml.safe_load_all(yaml_text) if isinstance(d, dict)]
    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []
    edge_idx = 1

    roles: dict[str, dict[str, Any]] = {}
    bindings: list[dict[str, Any]] = []

    for doc in docs:
        kind = doc.get("kind", "")
        meta = doc.get("metadata") or {}
        name = meta.get("name", "unnamed")
        ns = meta.get("namespace", "default")

        if kind == "ServiceAccount":
            sa_id = f"k8s-sa-{_slug(ns)}-{_slug(name)}"
            _ensure_node(
                nodes,
                sa_id,
                f"sa/{name}",
                "k8s_sa",
                "kubernetes",
                1,
                metadata={"namespace": ns},
            )
            annotations = meta.get("annotations") or {}
            role_arn = annotations.get("eks.amazonaws.com/role-arn")
            if role_arn:
                aws_id = f"aws-irsa-{_slug(role_arn.split('/')[-1])}"
                _ensure_node(
                    nodes,
                    aws_id,
                    role_arn.split("/")[-1],
                    "iam_role",
                    "hybrid",
                    2,
                    metadata={"arn": role_arn},
                )
                edges.append(
                    {
                        "id": f"k8s-e{edge_idx}",
                        "source": sa_id,
                        "target": aws_id,
                        "relation": "IRSA_OIDC_FEDERATION",
                        "weight": 1.0,
                        "actions": ["sts:AssumeRoleWithWebIdentity"],
                        "mfa_required": False,
                        "wildcard": False,
                        "cross_account": False,
                        "remediable": True,
                    }
                )
                edge_idx += 1

        elif kind in ("Pod", "Deployment"):
            spec = doc.get("spec") or {}
            if kind == "Deployment":
                spec = (spec.get("template") or {}).get("spec") or {}
            pod_id = f"k8s-pod-{_slug(name)}"
            _ensure_node(
                nodes,
                pod_id,
                f"pod/{name}",
                "entry_point",
                "kubernetes",
                0,
                is_entry_point=True,
                metadata={"namespace": ns},
            )
            sa_name = spec.get("serviceAccountName") or "default"
            sa_id = f"k8s-sa-{_slug(ns)}-{_slug(sa_name)}"
            _ensure_node(nodes, sa_id, f"sa/{sa_name}", "k8s_sa", "kubernetes", 1)
            edges.append(
                {
                    "id": f"k8s-e{edge_idx}",
                    "source": pod_id,
                    "target": sa_id,
                    "relation": "POD_MOUNTS_SA_TOKEN",
                    "weight": 1.0,
                    "actions": ["token/mount"],
                    "mfa_required": False,
                    "wildcard": False,
                    "cross_account": False,
                    "remediable": True,
                }
            )
            edge_idx += 1

        elif kind in ("Role", "ClusterRole"):
            roles[name] = doc

        elif kind in ("RoleBinding", "ClusterRoleBinding"):
            bindings.append(doc)

    # Wire bindings -> roles -> sensitive K8s crown jewels
    for b in bindings:
        meta = b.get("metadata") or {}
        b_ns = meta.get("namespace", "default")
        role_ref = (b.get("roleRef") or {}).get("name", "unknown-role")
        role_doc = roles.get(role_ref, {})
        rules = role_doc.get("rules") or []
        role_node_id = f"k8s-role-{_slug(role_ref)}"
        _ensure_node(nodes, role_node_id, f"Role:{role_ref}", "policy", "kubernetes", 2)

        actions: list[str] = []
        is_wildcard = False
        reaches_secrets = False
        for rule in rules:
            resources = rule.get("resources") or []
            verbs = rule.get("verbs") or []
            if "*" in resources or "*" in verbs:
                is_wildcard = True
            if "secrets" in resources or "*" in resources or "pods/exec" in resources:
                reaches_secrets = True
            for r in resources[:2]:
                for v in verbs[:2]:
                    actions.append(f"{r}/{v}")

        for subj in b.get("subjects") or []:
            if subj.get("kind") == "ServiceAccount":
                s_name = subj.get("name", "default")
                s_ns = subj.get("namespace", b_ns)
                sa_id = f"k8s-sa-{_slug(s_ns)}-{_slug(s_name)}"
                _ensure_node(nodes, sa_id, f"sa/{s_name}", "k8s_sa", "kubernetes", 1)
                edges.append(
                    {
                        "id": f"k8s-e{edge_idx}",
                        "source": sa_id,
                        "target": role_node_id,
                        "relation": (
                            "K8S_CLUSTER_ROLE_BINDING"
                            if b.get("kind") == "ClusterRoleBinding"
                            else "ROLE_BINDING"
                        ),
                        "weight": 1.1,
                        "actions": actions or ["secrets/get"],
                        "mfa_required": False,
                        "wildcard": is_wildcard,
                        "cross_account": False,
                        "remediable": True,
                    }
                )
                edge_idx += 1

        if reaches_secrets or role_ref == "cluster-admin":
            cj_id = "k8s-cj-cluster-secrets"
            _ensure_node(
                nodes,
                cj_id,
                "Cluster Secrets & Credentials",
                "crown_jewel",
                "kubernetes",
                3,
                is_crown_jewel=True,
            )
            edges.append(
                {
                    "id": f"k8s-e{edge_idx}",
                    "source": role_node_id,
                    "target": cj_id,
                    "relation": "READ_K8S_SECRET",
                    "weight": 0.9,
                    "actions": actions or ["secrets/*"],
                    "mfa_required": False,
                    "wildcard": is_wildcard,
                    "cross_account": False,
                    "remediable": True,
                }
            )
            edge_idx += 1

    # Ensure at least one entry point exists if user uploaded only SA+RBAC
    if not any(n["is_entry_point"] for n in nodes.values()) and nodes:
        for n in nodes.values():
            if n["kind"] == "k8s_sa":
                n["is_entry_point"] = True
                n["tier"] = 0
                break

    return {
        "id": "iac-k8s-scan",
        "name": "Ingested Kubernetes RBAC Posture",
        "description": "Compiled from Kubernetes ServiceAccounts, Pods, Roles, and RoleBindings.",
        "provider": "kubernetes",
        "nodes": list(nodes.values()),
        "edges": edges,
    }


def parse_aws_gaad_json(payload: dict[str, Any]) -> dict[str, Any]:
    """Compile `aws iam get-account-authorization-details` JSON into an IAMGraph environment."""
    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []
    edge_idx = 1

    policy_docs: dict[str, dict[str, Any]] = {}
    for pol in payload.get("Policies") or []:
        arn = pol.get("Arn", pol.get("PolicyName", ""))
        for ver in pol.get("PolicyVersionList") or []:
            if ver.get("IsDefaultVersion", True):
                policy_docs[arn] = _parse_policy_doc(ver.get("Document"))
                break

    def _wire_statements(src_id: str, statements: list[dict[str, Any]]) -> None:
        nonlocal edge_idx
        for stmt in statements:
            if stmt.get("Effect") != "Allow":
                continue
            actions = stmt.get("Action", [])
            if isinstance(actions, str):
                actions = [actions]
            is_wild = stmt.get("Resource") == "*" or any("*" in str(a) for a in actions)
            if any(a in ESCALATION_ACTIONS or a.endswith(":*") for a in actions):
                cj_id = "aws-cj-account-admin"
                _ensure_node(
                    nodes,
                    cj_id,
                    "AWS Account Crown Jewels",
                    "crown_jewel",
                    "aws",
                    3,
                    is_crown_jewel=True,
                )
                edges.append(
                    {
                        "id": f"gaad-e{edge_idx}",
                        "source": src_id,
                        "target": cj_id,
                        "relation": "IAM_POLICY_ESCALATION",
                        "weight": 0.9,
                        "actions": actions[:5],
                        "mfa_required": False,
                        "wildcard": is_wild,
                        "cross_account": False,
                        "remediable": True,
                    }
                )
                edge_idx += 1

    for user in payload.get("UserDetailList") or []:
        uname = user.get("UserName", "iam-user")
        uid = f"user-{_slug(uname)}"
        _ensure_node(nodes, uid, uname, "entry_point", "aws", 0, is_entry_point=True)
        for inline in user.get("UserPolicyList") or []:
            _wire_statements(uid, _parse_policy_doc(inline.get("PolicyDocument")).get("Statement", []))
        for attached in user.get("AttachedManagedPolicies") or []:
            doc = policy_docs.get(attached.get("PolicyArn", ""), {})
            _wire_statements(uid, doc.get("Statement", []))

    for role in payload.get("RoleDetailList") or []:
        rname = role.get("RoleName", "iam-role")
        rid = f"role-{_slug(rname)}"
        _ensure_node(nodes, rid, rname, "iam_role", "aws", 1)
        trust = _parse_policy_doc(role.get("AssumeRolePolicyDocument"))
        for stmt in trust.get("Statement", []):
            if stmt.get("Effect") != "Allow":
                continue
            principal = stmt.get("Principal") or {}
            p_str = json.dumps(principal)
            pid = f"entry-{_slug(rname)}-trust"
            _ensure_node(
                nodes,
                pid,
                f"Trust:{rname}",
                "entry_point",
                "aws",
                0,
                is_entry_point=True,
            )
            edges.append(
                {
                    "id": f"gaad-e{edge_idx}",
                    "source": pid,
                    "target": rid,
                    "relation": "ASSUME_ROLE_TRUST",
                    "weight": 1.1,
                    "actions": ["sts:AssumeRole"],
                    "mfa_required": "MultiFactorAuthPresent" in json.dumps(stmt.get("Condition") or {}),
                    "wildcard": "*" in p_str,
                    "cross_account": "arn:aws:iam::" in p_str,
                    "remediable": True,
                }
            )
            edge_idx += 1

        for inline in role.get("RolePolicyList") or []:
            _wire_statements(rid, _parse_policy_doc(inline.get("PolicyDocument")).get("Statement", []))
        for attached in role.get("AttachedManagedPolicies") or []:
            doc = policy_docs.get(attached.get("PolicyArn", ""), {})
            _wire_statements(rid, doc.get("Statement", []))

    return {
        "id": "aws-gaad-snapshot",
        "name": "AWS Account Authorization Snapshot",
        "description": "Compiled from `aws iam get-account-authorization-details` JSON.",
        "provider": "aws",
        "nodes": list(nodes.values()),
        "edges": edges,
    }


def parse_kubectl_json(payload: dict[str, Any]) -> dict[str, Any]:
    """Compile `kubectl get ... -o json` List into an IAMGraph environment."""
    items = payload.get("items") if isinstance(payload.get("items"), list) else [payload]
    yaml_docs = "\n---\n".join(yaml.safe_dump(item, sort_keys=False) for item in items if isinstance(item, dict))
    env = parse_k8s_yaml(yaml_docs)
    env["id"] = "kubectl-snapshot"
    env["name"] = "Kubernetes Live kubectl Snapshot"
    env["description"] = "Compiled from `kubectl get -o json` cluster RBAC export."
    return env


def parse_terraform_hcl(hcl_text: str) -> dict[str, Any]:
    """Compile raw Terraform `.tf` HCL blocks into an IAMGraph environment."""
    chunks = re.split(r'(?=^resource\s+"[^"]+"\s+"[^"]+"\s*\{)', hcl_text.strip(), flags=re.MULTILINE)
    header_re = re.compile(r'^resource\s+"([^"]+)"\s+"([^"]+)"\s*\{(.*)', re.DOTALL)
    resources: list[dict[str, Any]] = []
    for chunk in chunks:
        hm = header_re.match(chunk.strip())
        if not hm:
            continue
        rtype, rname, body = hm.group(1), hm.group(2), hm.group(3)
        values: dict[str, Any] = {}
        for key in ("name", "role", "policy_arn", "identifier", "bucket"):
            m = re.search(rf'{key}\s*=\s*"([^"]+)"', body)
            if m:
                values[key] = m.group(1)

        # Extract heredoc JSON policies (assume_role_policy / policy)
        for pkey in ("assume_role_policy", "policy"):
            heredoc = re.search(
                rf"{pkey}\s*=\s*<<-?(\w+)\s*\n(.*?)\n\s*\1",
                body,
                re.DOTALL,
            )
            if heredoc:
                values[pkey] = heredoc.group(2).strip()
            else:
                jsonencode = re.search(
                    rf"{pkey}\s*=\s*jsonencode\((.*?)\)\s*(?:\n|$)",
                    body,
                    re.DOTALL,
                )
                if jsonencode:
                    values[pkey] = jsonencode.group(1).strip()

        resources.append({"type": rtype, "name": rname, "values": values})

    env = parse_terraform_json({"resources": resources})
    env["id"] = "iac-terraform-hcl-scan"
    env["name"] = "Ingested Terraform HCL (.tf) Posture"
    env["description"] = "Compiled directly from raw Terraform HCL resource blocks."
    return env
