"use client";

import React, { useMemo } from "react";
import type { AttackPath, GraphEdge, GraphNode } from "@/lib/types";

interface AttackGraphCanvasProps {
  nodes: GraphNode[];
  edges: GraphEdge[];
  activePath: AttackPath | null;
  blastNodeIds: Set<string>;
  selectedNodeId: string | null;
  removedEdgeIds: Set<string>;
  onSelectNode: (nodeId: string) => void;
}

const TIER_LABELS = ["Entry Points", "Identities / SAs", "Pivots & Roles", "Crown Jewels"];

export function AttackGraphCanvas({
  nodes,
  edges,
  activePath,
  blastNodeIds,
  selectedNodeId,
  removedEdgeIds,
  onSelectNode,
}: AttackGraphCanvasProps) {
  const layout = useMemo(() => {
    const width = 880;
    const height = 430;
    const tiers: Record<number, GraphNode[]> = { 0: [], 1: [], 2: [], 3: [] };
    for (const node of nodes) {
      const t = Math.max(0, Math.min(3, node.tier));
      tiers[t].push(node);
    }

    const positions: Record<string, { x: number; y: number }> = {};
    const colXs = [110, 340, 565, 775];
    for (let t = 0; t <= 3; t++) {
      const group = tiers[t];
      const count = group.length || 1;
      const usableH = height - 90;
      const step = usableH / (count + 1);
      group.forEach((n, idx) => {
        positions[n.id] = {
          x: colXs[t],
          y: 55 + step * (idx + 1),
        };
      });
    }
    return { width, height, positions, colXs };
  }, [nodes]);

  const activePathNodes = new Set(activePath?.node_ids ?? []);
  const activePathEdges = new Set(activePath?.edge_ids ?? []);

  return (
    <div className="relative w-full overflow-x-auto rounded-xl border border-slate-800/80 bg-[#0b1220] p-3">
      <svg
        viewBox={`0 0 ${layout.width} ${layout.height}`}
        className="h-[390px] w-full min-w-[740px]"
      >
        <defs>
          <marker
            id="arrow-default"
            viewBox="0 0 10 10"
            refX="9"
            refY="5"
            markerWidth="6"
            markerHeight="6"
            orient="auto-start-reverse"
          >
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#475569" />
          </marker>
          <marker
            id="arrow-attack"
            viewBox="0 0 10 10"
            refX="9"
            refY="5"
            markerWidth="7"
            markerHeight="7"
            orient="auto-start-reverse"
          >
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#fb7185" />
          </marker>
          <marker
            id="arrow-removed"
            viewBox="0 0 10 10"
            refX="9"
            refY="5"
            markerWidth="6"
            markerHeight="6"
            orient="auto-start-reverse"
          >
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#10b981" />
          </marker>
        </defs>

        {/* Tier Column Headers */}
        {layout.colXs.map((cx, idx) => (
          <g key={TIER_LABELS[idx]}>
            <line
              x1={cx}
              y1={32}
              x2={cx}
              y2={layout.height - 14}
              stroke="#1e293b"
              strokeDasharray="4 4"
            />
            <text
              x={cx}
              y={22}
              textAnchor="middle"
              className="fill-slate-400 text-[11px] font-semibold uppercase tracking-wider"
            >
              {TIER_LABELS[idx]}
            </text>
          </g>
        ))}

        {/* Directed Edges */}
        {edges.map((edge) => {
          const p1 = layout.positions[edge.source];
          const p2 = layout.positions[edge.target];
          if (!p1 || !p2) return null;

          const isRemoved = removedEdgeIds.has(edge.id);
          const isHot = !isRemoved && activePathEdges.has(edge.id);
          const dx = (p2.x - p1.x) * 0.45;
          const d = `M ${p1.x + 62} ${p1.y} C ${p1.x + 62 + dx} ${p1.y}, ${
            p2.x - 62 - dx
          } ${p2.y}, ${p2.x - 64} ${p2.y}`;

          return (
            <g key={edge.id}>
              <path
                d={d}
                fill="none"
                stroke={isRemoved ? "#10b981" : isHot ? "#fb7185" : "#334155"}
                strokeWidth={isHot ? 2.8 : 1.5}
                strokeDasharray={isRemoved ? "5 5" : undefined}
                strokeOpacity={isRemoved ? 0.45 : isHot ? 0.95 : 0.7}
                markerEnd={
                  isRemoved
                    ? "url(#arrow-removed)"
                    : isHot
                      ? "url(#arrow-attack)"
                      : "url(#arrow-default)"
                }
              />
              {isHot && (
                <text
                  x={(p1.x + p2.x) / 2}
                  y={(p1.y + p2.y) / 2 - 6}
                  textAnchor="middle"
                  className="fill-rose-300 text-[9px] font-semibold"
                >
                  {edge.relation}
                </text>
              )}
            </g>
          );
        })}

        {/* Nodes */}
        {nodes.map((node) => {
          const pos = layout.positions[node.id];
          if (!pos) return null;

          const isSelected = selectedNodeId === node.id;
          const inPath = activePathNodes.has(node.id);
          const inBlast = blastNodeIds.has(node.id);

          let borderColor = "#334155";
          let fillColor = "#111a2e";
          if (node.is_crown_jewel) {
            borderColor = "#f59e0b";
            fillColor = "#1f1612";
          } else if (node.is_entry_point) {
            borderColor = "#38bdf8";
            fillColor = "#0f1c2e";
          }
          if (inPath) borderColor = "#fb7185";
          if (inBlast) borderColor = "#22d3ee";
          if (isSelected) borderColor = "#34d399";

          return (
            <g
              key={node.id}
              transform={`translate(${pos.x - 62}, ${pos.y - 22})`}
              onClick={() => onSelectNode(node.id)}
              className="cursor-pointer transition-opacity hover:opacity-90"
            >
              <rect
                width={124}
                height={44}
                rx={9}
                fill={fillColor}
                stroke={borderColor}
                strokeWidth={isSelected || inPath || inBlast ? 2.2 : 1.3}
              />
              <text
                x={62}
                y={19}
                textAnchor="middle"
                className="fill-slate-100 text-[10.5px] font-semibold"
              >
                {node.label.length > 18 ? `${node.label.slice(0, 17)}…` : node.label}
              </text>
              <text
                x={62}
                y={34}
                textAnchor="middle"
                className="fill-slate-400 text-[9px]"
              >
                {node.provider.toUpperCase()} · Risk {Math.round(node.privilege_score)}
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}
