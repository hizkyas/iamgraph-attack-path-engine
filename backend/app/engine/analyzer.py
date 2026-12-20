"""Attack-path discovery, choke-point centrality, and blast-radius analyzer."""

from __future__ import annotations

from typing import Any

import networkx as nx

from app.engine.compliance import detect_toxic_combinations, map_mitre_findings
from app.engine.escalation_rules import compute_bayesian_path_likelihood
from app.engine.graph_builder import build_identity_graph
from app.engine.remediation import generate_policy_diff
from app.engine.risk_model import score_nodes_and_principals
from app.models import (
    AnalysisReport,
    AnalysisSummary,
    AttackPath,
    BlastRadiusResult,
    ChokePoint,
    GraphEdge,
    GraphNode,
    MostLikelyBreachPath,
    MultiBreachResult,
    OptimalRemediationSet,
    PolicyDiff,
    RemediationSimResult,
    SecurityZone,
    Severity,
)


def _severity_from_score(score: float) -> Severity:
    if score >= 82.0:
        return "CRITICAL"
    if score >= 62.0:
        return "HIGH"
    if score >= 40.0:
        return "MEDIUM"
    return "LOW"


def find_attack_paths(
    graph: nx.DiGraph,
    nodes_map: dict[str, GraphNode],
    edges_map: dict[str, GraphEdge],
    entry_ids: list[str] | None = None,
    max_hops: int = 8,
) -> list[AttackPath]:
    """Discover and rank simple escalation paths from entry nodes to crown jewels."""
    sources = entry_ids or [nid for nid, n in nodes_map.items() if n.is_entry_point]
    targets = [nid for nid, n in nodes_map.items() if n.is_crown_jewel]

    paths: list[AttackPath] = []
    path_counter = 1

    for src in sources:
        if src not in graph:
            continue
        for dst in targets:
            if dst not in graph or src == dst:
                continue
            for node_seq in nx.all_simple_paths(graph, source=src, target=dst, cutoff=max_hops):
                edge_ids: list[str] = []
                techniques: list[str] = []
                edge_probs: list[float] = []
                total_weight = 0.0
                wildcard_hits = 0
                no_mfa_hits = 0

                for i in range(len(node_seq) - 1):
                    u, v = node_seq[i], node_seq[i + 1]
                    edata = graph.get_edge_data(u, v)
                    eid = edata["id"]
                    edge_obj = edges_map[eid]
                    edge_ids.append(eid)
                    techniques.append(edge_obj.relation)
                    edge_probs.append(edge_obj.exploitability_prob)
                    total_weight += edge_obj.weight
                    if edge_obj.wildcard:
                        wildcard_hits += 1
                    if not edge_obj.mfa_required:
                        no_mfa_hits += 1

                hops = len(edge_ids)
                compromise_prob = compute_bayesian_path_likelihood(edge_probs)
                # Shorter paths with wildcards and no MFA are highest risk
                raw_risk = (
                    95.0
                    - (hops - 1) * 5.5
                    + wildcard_hits * 4.5
                    + no_mfa_hits * 2.0
                    - total_weight * 1.8
                )
                risk_score = round(max(20.0, min(99.5, raw_risk)), 1)

                paths.append(
                    AttackPath(
                        id=f"path-{path_counter}",
                        entry_node=src,
                        target_node=dst,
                        hops=hops,
                        node_ids=node_seq,
                        edge_ids=edge_ids,
                        total_weight=round(total_weight, 2),
                        risk_score=risk_score,
                        compromise_probability=compromise_prob,
                        severity=_severity_from_score(risk_score),
                        techniques=techniques,
                    )
                )
                path_counter += 1

    paths.sort(key=lambda p: (p.risk_score, -p.hops), reverse=True)
    return paths


def compute_choke_points(
    attack_paths: list[AttackPath],
    edges_map: dict[str, GraphEdge],
    nodes_map: dict[str, GraphNode],
) -> list[ChokePoint]:
    """Rank remediable edges by the percentage of attack paths they eliminate."""
    total_paths = len(attack_paths)
    if total_paths == 0:
        return []

    edge_hit_counts: dict[str, int] = {}
    for path in attack_paths:
        for eid in set(path.edge_ids):
            edge = edges_map.get(eid)
            if edge and edge.remediable:
                edge_hit_counts[eid] = edge_hit_counts.get(eid, 0) + 1

    choke_points: list[ChokePoint] = []
    for eid, count in edge_hit_counts.items():
        edge = edges_map[eid]
        src_label = nodes_map[edge.source].label
        dst_label = nodes_map[edge.target].label
        reduction = round((count / total_paths) * 100.0, 1)
        choke_points.append(
            ChokePoint(
                edge_id=eid,
                source=edge.source,
                target=edge.target,
                relation=edge.relation,
                paths_broken=count,
                total_paths=total_paths,
                reduction_pct=reduction,
                remediation_title=f"Restrict {edge.relation} ({src_label} -> {dst_label})",
                remediation_summary=(
                    f"Breaking this edge eliminates {count} of {total_paths} attack paths ({reduction}%)."
                ),
            )
        )

    choke_points.sort(key=lambda c: (c.paths_broken, c.reduction_pct), reverse=True)
    return choke_points


def compute_optimal_remediation_set(
    attack_paths: list[AttackPath],
    edges_map: dict[str, GraphEdge],
) -> OptimalRemediationSet:
    """Greedy minimum-cut set cover to eliminate the maximum attack paths with fewest edges."""
    total_paths = len(attack_paths)
    if total_paths == 0:
        return OptimalRemediationSet(
            edge_ids=[],
            paths_eliminated=0,
            total_paths=0,
            reduction_pct=100.0,
            summary="No active attack paths detected.",
        )

    uncovered = set(range(total_paths))
    chosen: list[str] = []

    # Map each remediable edge to the set of path indices it breaks
    edge_to_paths: dict[str, set[int]] = {}
    for idx, path in enumerate(attack_paths):
        for eid in path.edge_ids:
            edge = edges_map.get(eid)
            if edge and edge.remediable:
                edge_to_paths.setdefault(eid, set()).add(idx)

    while uncovered and edge_to_paths:
        best_edge = max(
            edge_to_paths.keys(),
            key=lambda eid: len(edge_to_paths[eid] & uncovered),
        )
        newly_covered = edge_to_paths[best_edge] & uncovered
        if not newly_covered:
            break
        chosen.append(best_edge)
        uncovered -= newly_covered
        del edge_to_paths[best_edge]

    eliminated = total_paths - len(uncovered)
    reduction = round((eliminated / total_paths) * 100.0, 1)
    return OptimalRemediationSet(
        edge_ids=chosen,
        paths_eliminated=eliminated,
        total_paths=total_paths,
        reduction_pct=reduction,
        summary=(
            f"Minimum-cut remediation of {len(chosen)} edge(s) eliminates "
            f"{eliminated}/{total_paths} paths ({reduction}%)."
        ),
    )


def find_most_likely_breach_dijkstra(
    graph: nx.DiGraph,
    nodes_map: dict[str, GraphNode],
    edges_map: dict[str, GraphEdge],
) -> MostLikelyBreachPath | None:
    """Use Dijkstra (-log exploitability) to find the highest-probability breach path."""
    entries = [nid for nid, n in nodes_map.items() if n.is_entry_point and nid in graph]
    targets = [nid for nid, n in nodes_map.items() if n.is_crown_jewel and nid in graph]

    best: MostLikelyBreachPath | None = None
    for src in entries:
        for dst in targets:
            try:
                node_seq = nx.dijkstra_path(graph, source=src, target=dst, weight="log_cost")
            except nx.NetworkXNoPath:
                continue
            edge_ids: list[str] = []
            probs: list[float] = []
            log_sum = 0.0
            for i in range(len(node_seq) - 1):
                eid = graph.get_edge_data(node_seq[i], node_seq[i + 1])["id"]
                edge_ids.append(eid)
                probs.append(edges_map[eid].exploitability_prob)
                log_sum += edges_map[eid].log_cost
            joint = compute_bayesian_path_likelihood(probs)
            candidate = MostLikelyBreachPath(
                entry_node=src,
                target_node=dst,
                node_ids=node_seq,
                edge_ids=edge_ids,
                joint_probability=joint,
                total_log_cost=round(log_sum, 4),
            )
            if best is None or candidate.joint_probability > best.joint_probability:
                best = candidate
    return best


def detect_security_zones(
    graph: nx.DiGraph,
    nodes_map: dict[str, GraphNode],
) -> list[SecurityZone]:
    """Segment the identity graph into modularity communities (blast zones)."""
    if graph.number_of_edges() == 0 or graph.number_of_nodes() < 2:
        return []
    undirected = graph.to_undirected()
    communities = nx.community.greedy_modularity_communities(undirected)
    node_to_zone: dict[str, int] = {}
    for idx, comm in enumerate(communities):
        for nid in comm:
            node_to_zone[nid] = idx

    zones: list[SecurityZone] = []
    for idx, comm in enumerate(communities):
        nids = sorted(comm)
        cross_edges = sum(
            1
            for u, v in graph.edges()
            if (u in comm and v not in comm) or (v in comm and u not in comm)
        )
        zones.append(
            SecurityZone(
                zone_id=f"zone-{idx + 1}",
                node_ids=nids,
                contains_entry=any(nodes_map[n].is_entry_point for n in nids if n in nodes_map),
                contains_crown_jewel=any(nodes_map[n].is_crown_jewel for n in nids if n in nodes_map),
                cross_zone_edges=cross_edges,
            )
        )
    return zones


def analyze_environment(env: dict[str, Any]) -> AnalysisReport:
    """Run full attack-path, ML risk, and choke-point analysis on an environment."""
    graph, nodes_map, edges_map = build_identity_graph(env)
    nodes_map, principal_risks = score_nodes_and_principals(graph, nodes_map, edges_map)
    attack_paths = find_attack_paths(graph, nodes_map, edges_map)
    choke_points = compute_choke_points(attack_paths, edges_map, nodes_map)
    mitre_findings = map_mitre_findings(attack_paths, edges_map)
    toxic_combinations = detect_toxic_combinations(attack_paths, nodes_map, edges_map)
    optimal_remediation = compute_optimal_remediation_set(attack_paths, edges_map)
    most_likely_breach = find_most_likely_breach_dijkstra(graph, nodes_map, edges_map)
    security_zones = detect_security_zones(graph, nodes_map)

    crown_jewels = [n for n in nodes_map.values() if n.is_crown_jewel]
    exposed_cj_ids = {p.target_node for p in attack_paths}
    critical_count = sum(1 for p in attack_paths if p.severity == "CRITICAL")
    top_reduction = choke_points[0].reduction_pct if choke_points else 0.0
    mean_risk = (
        round(sum(p.privilege_score for p in principal_risks) / len(principal_risks), 1)
        if principal_risks
        else 0.0
    )

    summary = AnalysisSummary(
        total_nodes=len(nodes_map),
        total_edges=len(edges_map),
        attack_paths_count=len(attack_paths),
        critical_paths_count=critical_count,
        crown_jewels_exposed=len(exposed_cj_ids),
        total_crown_jewels=len(crown_jewels),
        top_choke_point_reduction_pct=top_reduction,
        mean_risk_score=mean_risk,
    )

    return AnalysisReport(
        scenario_id=env.get("id", "custom-env"),
        scenario_name=env.get("name", "Custom Cloud & Kubernetes Environment"),
        description=env.get("description", "User-supplied IAM/RBAC graph analysis."),
        summary=summary,
        nodes=list(nodes_map.values()),
        edges=list(edges_map.values()),
        attack_paths=attack_paths,
        choke_points=choke_points,
        principal_risks=principal_risks,
        mitre_findings=mitre_findings,
        toxic_combinations=toxic_combinations,
        optimal_remediation=optimal_remediation,
        security_zones=security_zones,
        most_likely_breach=most_likely_breach,
    )


def simulate_multi_node_breach(
    env: dict[str, Any],
    compromised_node_ids: list[str],
) -> MultiBreachResult:
    """Simulate simultaneous compromise of multiple identities/workloads."""
    graph, nodes_map, edges_map = build_identity_graph(env)
    valid_nodes = [nid for nid in compromised_node_ids if nid in nodes_map]
    if not valid_nodes:
        raise ValueError("No valid compromised_node_ids found in environment graph")

    all_reachable: set[str] = set()
    for nid in valid_nodes:
        all_reachable.update(nx.descendants(graph, nid))

    crown_jewels = sorted(nid for nid in all_reachable if nodes_map[nid].is_crown_jewel)
    paths = find_attack_paths(graph, nodes_map, edges_map, entry_ids=valid_nodes)
    max_prob = max((p.compromise_probability for p in paths), default=0.0)
    total_non_entry = max(len(nodes_map) - len(valid_nodes), 1)
    combined_score = round(
        min(100.0, (len(all_reachable) / total_non_entry) * 45.0 + min(len(crown_jewels) * 22.0, 55.0)),
        1,
    )

    return MultiBreachResult(
        compromised_nodes=valid_nodes,
        total_reachable_nodes=len(all_reachable),
        reachable_crown_jewels=crown_jewels,
        combined_blast_score=combined_score,
        max_compromise_probability=max_prob,
        attack_paths=paths,
    )


def simulate_blast_radius(env: dict[str, Any], node_id: str) -> BlastRadiusResult:
    """Compute reachable nodes, exposed crown jewels, and paths from a compromised node."""
    graph, nodes_map, edges_map = build_identity_graph(env)
    if node_id not in nodes_map:
        raise ValueError(f"Node '{node_id}' not found in environment graph")

    reachable = sorted(nx.descendants(graph, node_id))
    crown_jewels = [nid for nid in reachable if nodes_map[nid].is_crown_jewel]
    paths = find_attack_paths(graph, nodes_map, edges_map, entry_ids=[node_id])

    total_non_self = max(len(nodes_map) - 1, 1)
    reach_ratio = len(reachable) / total_non_self
    cj_bonus = min(len(crown_jewels) * 22.0, 55.0)
    blast_score = round(min(100.0, reach_ratio * 45.0 + cj_bonus), 1)

    return BlastRadiusResult(
        compromised_node=node_id,
        reachable_nodes=reachable,
        reachable_crown_jewels=crown_jewels,
        blast_radius_score=blast_score,
        paths_from_node=paths,
    )


def simulate_remediation(
    env: dict[str, Any],
    remove_edge_ids: list[str],
) -> RemediationSimResult:
    """Simulate removing choke-point edges and generate least-privilege policy diffs."""
    orig_graph, orig_nodes, orig_edges = build_identity_graph(env)
    orig_paths = find_attack_paths(orig_graph, orig_nodes, orig_edges)

    rem_set = set(remove_edge_ids)
    new_graph, new_nodes, new_edges = build_identity_graph(env, removed_edge_ids=rem_set)
    new_paths = find_attack_paths(new_graph, new_nodes, new_edges)

    orig_count = len(orig_paths)
    rem_count = len(new_paths)
    reduction = (
        round(((orig_count - rem_count) / orig_count) * 100.0, 1)
        if orig_count > 0
        else 0.0
    )
    exposed_cj = len({p.target_node for p in new_paths})

    diffs: list[PolicyDiff] = []
    for eid in remove_edge_ids:
        edge = orig_edges.get(eid)
        if not edge:
            continue
        diffs.append(
            generate_policy_diff(
                edge=edge,
                source_node=orig_nodes[edge.source],
                target_node=orig_nodes[edge.target],
            )
        )

    return RemediationSimResult(
        removed_edge_ids=remove_edge_ids,
        original_paths_count=orig_count,
        remaining_paths_count=rem_count,
        reduction_pct=reduction,
        remaining_crown_jewels_exposed=exposed_cj,
        remaining_attack_paths=new_paths,
        policy_diffs=diffs,
    )
