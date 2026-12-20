"""Directed identity graph builder for AWS IAM and Kubernetes RBAC."""

from __future__ import annotations

from typing import Any

import networkx as nx

from app.models import GraphEdge, GraphNode


def build_identity_graph(
    env: dict[str, Any],
    removed_edge_ids: set[str] | None = None,
) -> tuple[nx.DiGraph, dict[str, GraphNode], dict[str, GraphEdge]]:
    """Build a directed NetworkX graph from an environment specification."""
    removed = removed_edge_ids or set()
    graph = nx.DiGraph()
    nodes_map: dict[str, GraphNode] = {}
    edges_map: dict[str, GraphEdge] = {}

    for raw_node in env.get("nodes", []):
        node = GraphNode(**raw_node)
        nodes_map[node.id] = node
        graph.add_node(
            node.id,
            label=node.label,
            kind=node.kind,
            provider=node.provider,
            tier=node.tier,
            is_entry_point=node.is_entry_point,
            is_crown_jewel=node.is_crown_jewel,
        )

    for raw_edge in env.get("edges", []):
        edge = GraphEdge(**raw_edge)
        if edge.id in removed:
            continue
        if edge.source not in nodes_map or edge.target not in nodes_map:
            continue
        edges_map[edge.id] = edge
        graph.add_edge(
            edge.source,
            edge.target,
            id=edge.id,
            relation=edge.relation,
            weight=edge.weight,
            wildcard=edge.wildcard,
            mfa_required=edge.mfa_required,
            cross_account=edge.cross_account,
            remediable=edge.remediable,
        )

    return graph, nodes_map, edges_map
