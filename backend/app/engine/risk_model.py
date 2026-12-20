"""ML-assisted privilege escalation and anomaly risk scoring for IAMGraph."""

from __future__ import annotations

import networkx as nx
import numpy as np
from sklearn.ensemble import IsolationForest

from app.models import GraphEdge, GraphNode, PrincipalRisk


def score_nodes_and_principals(
    graph: nx.DiGraph,
    nodes_map: dict[str, GraphNode],
    edges_map: dict[str, GraphEdge],
) -> tuple[dict[str, GraphNode], list[PrincipalRisk]]:
    """Compute ML anomaly scores (IsolationForest) and privilege scores for all nodes."""
    if not nodes_map:
        return nodes_map, []

    betweenness = nx.betweenness_centrality(graph, normalized=True)
    try:
        pagerank = nx.pagerank(graph, alpha=0.85, max_iter=200) if graph.number_of_edges() > 0 else {}
    except (nx.PowerIterationFailedConvergence, ZeroDivisionError):
        pagerank = {}
    crown_jewel_ids = [n_id for n_id, n in nodes_map.items() if n.is_crown_jewel]

    feature_rows: list[list[float]] = []
    node_ids = list(nodes_map.keys())

    # Precompute outgoing edges per node
    out_edges_by_node: dict[str, list[GraphEdge]] = {nid: [] for nid in node_ids}
    for edge in edges_map.values():
        if edge.source in out_edges_by_node:
            out_edges_by_node[edge.source].append(edge)

    reachable_map: dict[str, set[str]] = {}
    for nid in node_ids:
        reachable = nx.descendants(graph, nid) if nid in graph else set()
        reachable_map[nid] = reachable

        out_edges = out_edges_by_node[nid]
        wildcard_count = sum(1 for e in out_edges if e.wildcard)
        no_mfa_count = sum(1 for e in out_edges if not e.mfa_required)
        cross_acct_count = sum(1 for e in out_edges if e.cross_account)
        cj_hits = sum(1 for cj in crown_jewel_ids if cj in reachable or cj == nid)

        feature_rows.append(
            [
                float(graph.out_degree(nid) if nid in graph else 0),
                float(graph.in_degree(nid) if nid in graph else 0),
                float(betweenness.get(nid, 0.0)),
                float(wildcard_count),
                float(no_mfa_count),
                float(cross_acct_count),
                float(len(reachable)),
                float(cj_hits),
            ]
        )

    matrix = np.array(feature_rows, dtype=float)
    if len(node_ids) >= 4:
        model = IsolationForest(
            n_estimators=100,
            contamination=0.25,
            random_state=42,
        )
        model.fit(matrix)
        # decision_function: higher = more normal, lower = more anomalous
        raw_scores = -model.decision_function(matrix)
        min_s, max_s = float(raw_scores.min()), float(raw_scores.max())
        span = max(max_s - min_s, 1e-6)
        norm_anomalies = np.clip((raw_scores - min_s) / span, 0.05, 0.99)
    else:
        norm_anomalies = np.full(len(node_ids), 0.35)

    principal_risks: list[PrincipalRisk] = []

    for idx, nid in enumerate(node_ids):
        node = nodes_map[nid]
        out_edges = out_edges_by_node[nid]
        reachable = reachable_map[nid]
        cj_hits = sum(1 for cj in crown_jewel_ids if cj in reachable)

        wildcard_count = sum(1 for e in out_edges if e.wildcard)
        no_mfa_count = sum(1 for e in out_edges if not e.mfa_required)
        cross_acct_count = sum(1 for e in out_edges if e.cross_account)
        centrality = betweenness.get(nid, 0.0)
        anomaly = round(float(norm_anomalies[idx]), 3)

        # Deterministic privilege exposure score (0-100)
        priv_score = min(
            100.0,
            round(
                18.0 * min(cj_hits, 3)
                + 12.0 * min(wildcard_count, 3)
                + 8.0 * min(cross_acct_count, 2)
                + 25.0 * centrality
                + 15.0 * anomaly
                + (15.0 if node.is_entry_point and cj_hits > 0 else 0.0),
                1,
            ),
        )
        if node.is_crown_jewel:
            priv_score = max(priv_score, 85.0)

        node.privilege_score = priv_score
        node.anomaly_score = anomaly

        factors: list[str] = []
        if cj_hits > 0 and not node.is_crown_jewel:
            factors.append(f"Reaches {cj_hits} crown jewel(s)")
        if wildcard_count > 0:
            factors.append(f"{wildcard_count} wildcard permission edge(s)")
        if cross_acct_count > 0:
            factors.append("Cross-account / OIDC trust pivot")
        if no_mfa_count > 0 and not node.is_crown_jewel:
            factors.append("Missing MFA / ExternalId condition")
        if centrality > 0.12:
            factors.append("High graph betweenness choke point")
        if node.metadata.get("imdsv1_enabled"):
            factors.append("EC2 IMDSv1 credential exposure")
        if node.metadata.get("automount_sa_token"):
            factors.append("Auto-mounted K8s ServiceAccount token")

        if not node.is_crown_jewel:
            principal_risks.append(
                PrincipalRisk(
                    node_id=nid,
                    label=node.label,
                    kind=node.kind,
                    provider=node.provider,
                    privilege_score=priv_score,
                    anomaly_score=anomaly,
                    pagerank_score=round(float(pagerank.get(nid, 0.0)), 4),
                    blast_radius_count=len(reachable),
                    reachable_crown_jewels=cj_hits,
                    risk_factors=factors or ["Standard scoped principal"],
                )
            )

    principal_risks.sort(key=lambda p: (p.privilege_score, p.anomaly_score), reverse=True)
    return nodes_map, principal_risks
