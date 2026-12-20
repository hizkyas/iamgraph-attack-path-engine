"use client";

import React from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { PrincipalRisk } from "@/lib/types";

interface RiskChartsProps {
  principals: PrincipalRisk[];
}

export function RiskCharts({ principals }: RiskChartsProps) {
  const data = principals.slice(0, 7).map((p) => ({
    name: p.label.length > 14 ? `${p.label.slice(0, 13)}…` : p.label,
    Privilege: Math.round(p.privilege_score),
    Anomaly: Math.round(p.anomaly_score * 100),
  }));

  return (
    <div className="h-[260px] w-full">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} margin={{ top: 10, right: 12, left: -16, bottom: 5 }}>
          <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
          <XAxis
            dataKey="name"
            tick={{ fill: "#94a3b8", fontSize: 11 }}
            axisLine={{ stroke: "#334155" }}
          />
          <YAxis
            domain={[0, 100]}
            tick={{ fill: "#94a3b8", fontSize: 11 }}
            axisLine={{ stroke: "#334155" }}
          />
          <Tooltip
            contentStyle={{
              backgroundColor: "#0f172a",
              borderColor: "#334155",
              borderRadius: "8px",
              color: "#e2e8f0",
              fontSize: "12px",
            }}
          />
          <Legend wrapperStyle={{ fontSize: "12px", color: "#cbd5e1" }} />
          <Bar dataKey="Privilege" name="Privilege Exposure" fill="#fb7185" radius={[4, 4, 0, 0]} />
          <Bar dataKey="Anomaly" name="IsolationForest Anomaly %" fill="#22d3ee" radius={[4, 4, 0, 0]} />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}
