"use client";
import { PieChart, Pie, Cell, ResponsiveContainer } from "recharts";
import type { ScoreResult } from "@/lib/types";

interface ThreatScoreProps {
  score: ScoreResult;
}

export function ThreatScore({ score }: ThreatScoreProps) {
  if (score.insufficient_evidence) {
    return (
      <div className="flex flex-col items-center justify-center p-8">
        <div className="w-32 h-32 rounded-full flex items-center justify-center mb-4"
          style={{ backgroundColor: "rgba(107, 114, 128, 0.15)", border: "2px solid rgba(107, 114, 128, 0.3)" }}>
          <span className="text-4xl font-bold text-gray-400">?</span>
        </div>
        <p className="text-gray-400 font-medium">Insufficient Evidence</p>
        <p className="text-xs text-gray-500 mt-1 text-center max-w-xs">
          Not enough data from available sources to calculate a meaningful score.
        </p>
      </div>
    );
  }

  const data = [
    { name: "Safe", value: score.safe, color: "#10b981" },
    { name: "Suspicious", value: score.suspicious, color: "#f59e0b" },
    { name: "Malicious", value: score.malicious, color: "#ef4444" },
  ].filter((d) => d.value > 0);

  // Center readout aligns with overall risk classification (never contradicts risk badge)
  const combinedThreatScore = Math.min(100, Math.round(score.malicious + score.suspicious * 0.5));
  const centerDisplay =
    score.risk_level === "LOW"
      ? { label: "CLEAN", value: score.safe, color: "#10b981" }
      : score.malicious >= score.suspicious && score.malicious > 0
      ? { label: "MALICIOUS", value: score.malicious, color: "#ef4444" }
      : score.risk_level === "HIGH" || score.risk_level === "CRITICAL"
      ? { label: "RISK SCORE", value: combinedThreatScore, color: "#f97316" }
      : { label: "SUSPICIOUS", value: score.suspicious, color: "#f59e0b" };

  return (
    <div className="flex flex-col items-center w-full">
      <div className="relative w-48 h-48">
        <ResponsiveContainer width="100%" height="100%">
          <PieChart>
            <Pie
              data={data}
              cx="50%"
              cy="50%"
              innerRadius={54}
              outerRadius={74}
              paddingAngle={2}
              dataKey="value"
              strokeWidth={0}
            >
              {data.map((entry, index) => (
                <Cell key={index} fill={entry.color} />
              ))}
            </Pie>
          </PieChart>
        </ResponsiveContainer>
        {/* Center label */}
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="text-3xl font-bold tabular-nums" style={{ color: centerDisplay.color }}>
            {centerDisplay.value}%
          </span>
          <span className="text-[11px] font-semibold tracking-wider text-slate-400">
            {centerDisplay.label}
          </span>
        </div>
      </div>

      {/* Score rows */}
      <div className="mt-4 space-y-2.5 w-full max-w-[220px]">
        <ScoreRow label="Clean" value={score.safe} color="#10b981" emoji="✅" />
        <ScoreRow label="Suspicious" value={score.suspicious} color="#f59e0b" emoji="⚠️" />
        <ScoreRow label="Malicious" value={score.malicious} color="#ef4444" emoji="🔴" />
      </div>

      <p className="mt-4 text-xs text-slate-500 text-center leading-relaxed">
        Weighted multi-source evidence score (distinct from VirusTotal detection ratio).
      </p>
    </div>
  );
}

function ScoreRow({ label, value, color, emoji }: {
  label: string;
  value: number;
  color: string;
  emoji: string;
}) {
  return (
    <div className="flex items-center gap-2">
      <span className="text-sm">{emoji}</span>
      <span className="text-xs text-slate-400 w-20 flex-shrink-0">{label}</span>
      <div className="flex-1 rounded-full h-1.5 overflow-hidden" style={{ backgroundColor: "rgba(30, 41, 59, 0.8)" }}>
        <div className="h-full rounded-full transition-all duration-700" style={{ width: `${value}%`, backgroundColor: color }} />
      </div>
      <span className="text-xs font-semibold w-8 text-right" style={{ color }}>{value}%</span>
    </div>
  );
}
