"use client";
import { useEffect, useState, useCallback } from "react";
import { useRouter } from "next/navigation";
import { Globe, Server, FileText, Shield, AlertCircle, CheckCircle, HelpCircle, TrendingUp, RefreshCw } from "lucide-react";
import { ResponsiveContainer, BarChart, Bar, XAxis, YAxis, Tooltip, Cell, PieChart, Pie } from "recharts";
import { getIndicatorTypeLabel, truncate, formatDateTime, getRiskBgColor, getRiskDisplayLabel } from "@/lib/utils";

type DashboardData = {
  total: number;
  by_type: { url: number; ip: number; email_message: number };
  by_risk: { safe: number; suspicious: number; malicious: number; unknown: number };
  recent: Array<{
    id: string;
    indicator_type: string;
    indicator: string;
    risk_level: string | null;
    safe_score: number | null;
    suspicious_score: number | null;
    malicious_score: number | null;
    insufficient_evidence: boolean;
    created_at: string;
  }>;
};

function StatCard({ label, value, icon: Icon, color }: { label: string; value: number; icon: React.ElementType; color: string }) {
  return (
    <div
      className="rounded-xl p-5"
      style={{ backgroundColor: "rgba(15,23,42,0.8)", border: "1px solid rgba(6,182,212,0.12)" }}
    >
      <div className="flex items-center justify-between mb-3">
        <span className="text-xs font-medium text-slate-400">{label}</span>
        <Icon className="w-4 h-4" style={{ color }} />
      </div>
      <p className="text-3xl font-bold text-slate-100 tabular-nums">{value}</p>
    </div>
  );
}

function TypeIcon({ type }: { type: string }) {
  const icons: Record<string, React.ElementType> = { url: Globe, ip: Server, email_message: FileText };
  const Icon = icons[type] ?? Shield;
  return <Icon className="w-3.5 h-3.5 text-cyan-400 flex-shrink-0" />;
}

function formatRowScore(item: DashboardData["recent"][number]): { text: string; color: string } {
  if (item.insufficient_evidence || item.safe_score === null) return { text: "N/A", color: "text-slate-500" };
  const safe = Math.round(item.safe_score ?? 0);
  const sus = Math.round(item.suspicious_score ?? 0);
  const mal = Math.round(item.malicious_score ?? 0);
  if ((item.risk_level === "HIGH" || item.risk_level === "CRITICAL") && mal > 0) {
    return { text: `${mal}% Malicious`, color: "text-red-400" };
  }
  if (item.risk_level === "MEDIUM" || ((item.risk_level === "HIGH" || item.risk_level === "CRITICAL") && sus > 0)) {
    return { text: `${sus}% Suspicious`, color: "text-amber-400" };
  }
  return { text: `${safe}% Clean`, color: "text-emerald-400" };
}

export default function DashboardPage() {
  const router = useRouter();
  const [data, setData] = useState<DashboardData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadDashboard = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const r = await fetch("/api/dashboard");
      if (!r.ok) throw new Error("Failed to load dashboard");
      setData(await r.json());
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load dashboard");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    let active = true;
    fetch("/api/dashboard")
      .then((r) => {
        if (!r.ok) throw new Error("Failed to load dashboard");
        return r.json();
      })
      .then((json) => { if (active) setData(json); })
      .catch((e) => { if (active) setError(e instanceof Error ? e.message : "Failed to load dashboard"); })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, []);

  const typeChartData = data
    ? [
        { name: "URL", count: data.by_type.url, color: "#06b6d4" },
        { name: "IP", count: data.by_type.ip, color: "#3b82f6" },
        { name: "Email", count: data.by_type.email_message, color: "#8b5cf6" },
      ]
    : [];

  const riskChartData = data
    ? [
        { name: "Clean", value: data.by_risk.safe, color: "#10b981" },
        { name: "Suspicious", value: data.by_risk.suspicious, color: "#f59e0b" },
        { name: "Malicious", value: data.by_risk.malicious, color: "#ef4444" },
        { name: "Unknown", value: data.by_risk.unknown, color: "#64748b" },
      ].filter((d) => d.value > 0)
    : [];

  return (
    <div className="grid-bg min-h-screen" style={{ backgroundColor: "#020817" }}>
      <div className="max-w-6xl mx-auto px-4 sm:px-6 lg:px-8 py-10">
        {/* Header */}
        <div className="flex items-center justify-between gap-4 mb-8">
          <div className="flex items-center gap-2.5">
            <TrendingUp className="w-5 h-5 text-cyan-400" />
            <div>
              <h1 className="text-2xl font-bold text-slate-100">Dashboard</h1>
              <p className="text-sm text-slate-500 mt-0.5">Threat intelligence analytics from your scan history</p>
            </div>
          </div>
          <button
            onClick={loadDashboard}
            disabled={loading}
            className="flex items-center gap-2 px-3 py-2 rounded-lg text-xs font-medium text-slate-300 transition-colors"
            style={{ backgroundColor: "rgba(6,182,212,0.1)", border: "1px solid rgba(6,182,212,0.2)" }}
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </button>
        </div>

        {error && (
          <div
            className="rounded-xl p-4 mb-6 flex items-center gap-2 text-sm text-red-400"
            style={{ backgroundColor: "rgba(239,68,68,0.1)", border: "1px solid rgba(239,68,68,0.2)" }}
          >
            <AlertCircle className="w-4 h-4 flex-shrink-0" />
            {error}
          </div>
        )}

        {loading && !data ? (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            {Array.from({ length: 8 }).map((_, i) => (
              <div
                key={i}
                className="rounded-xl h-24 shimmer"
                style={{ backgroundColor: "rgba(15,23,42,0.8)", border: "1px solid rgba(6,182,212,0.12)" }}
              />
            ))}
          </div>
        ) : data && data.total === 0 ? (
          <div className="text-center py-16">
            <Shield className="w-12 h-12 text-slate-700 mx-auto mb-4" />
            <p className="text-slate-300 font-medium mb-2">No analyses yet</p>
            <p className="text-slate-500 text-sm mb-6">Start by analyzing a URL, IP address, or email message.</p>
            <button
              onClick={() => router.push("/")}
              className="px-5 py-2.5 rounded-xl text-sm font-semibold text-white"
              style={{ background: "linear-gradient(135deg, #06b6d4, #3b82f6)" }}
            >
              Start Analyzing
            </button>
          </div>
        ) : data ? (
          <>
            {/* Summary KPI Cards */}
            <div className="mb-6">
              <p className="text-xs font-semibold text-slate-500 uppercase tracking-wider mb-3">Indicators Analyzed</p>
              <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 sm:gap-4">
                <StatCard label="Total Scans" value={data.total} icon={Shield} color="#06b6d4" />
                <StatCard label="URLs" value={data.by_type.url} icon={Globe} color="#06b6d4" />
                <StatCard label="IP Addresses" value={data.by_type.ip} icon={Server} color="#3b82f6" />
                <StatCard label="Email Messages" value={data.by_type.email_message} icon={FileText} color="#8b5cf6" />
              </div>
            </div>

            <div className="mb-8">
              <p className="text-xs font-semibold text-slate-500 uppercase tracking-wider mb-3">Classification Breakdown</p>
              <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 sm:gap-4">
                <StatCard label="Clean (Low Risk)" value={data.by_risk.safe} icon={CheckCircle} color="#10b981" />
                <StatCard label="Suspicious" value={data.by_risk.suspicious} icon={AlertCircle} color="#f59e0b" />
                <StatCard label="Malicious" value={data.by_risk.malicious} icon={AlertCircle} color="#ef4444" />
                <StatCard label="Unknown" value={data.by_risk.unknown} icon={HelpCircle} color="#64748b" />
              </div>
            </div>

            {/* Charts Row */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 mb-8">
              <div
                className="rounded-xl p-5"
                style={{ backgroundColor: "rgba(15,23,42,0.8)", border: "1px solid rgba(6,182,212,0.12)" }}
              >
                <p className="text-sm font-semibold text-slate-200 mb-1">Scans by Indicator Type</p>
                <p className="text-xs text-slate-500 mb-4">Distribution across URL, IP, and Email submissions</p>
                <div className="h-52 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={typeChartData} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                      <XAxis dataKey="name" stroke="#64748b" fontSize={12} tickLine={false} axisLine={false} />
                      <YAxis stroke="#64748b" fontSize={12} tickLine={false} axisLine={false} allowDecimals={false} />
                      <Tooltip
                        cursor={{ fill: "rgba(6,182,212,0.08)" }}
                        contentStyle={{
                          backgroundColor: "#0f172a",
                          border: "1px solid rgba(6,182,212,0.25)",
                          borderRadius: "8px",
                          fontSize: "12px",
                          color: "#e2e8f0",
                        }}
                      />
                      <Bar dataKey="count" radius={[6, 6, 0, 0]} maxBarSize={56}>
                        {typeChartData.map((entry, idx) => (
                          <Cell key={idx} fill={entry.color} />
                        ))}
                      </Bar>
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>

              <div
                className="rounded-xl p-5"
                style={{ backgroundColor: "rgba(15,23,42,0.8)", border: "1px solid rgba(6,182,212,0.12)" }}
              >
                <p className="text-sm font-semibold text-slate-200 mb-1">Risk Classification Share</p>
                <p className="text-xs text-slate-500 mb-4">Proportion of Clean, Suspicious, and Malicious findings</p>
                {riskChartData.length === 0 ? (
                  <div className="h-52 flex items-center justify-center text-xs text-slate-500">No classified scans yet</div>
                ) : (
                  <div className="h-52 w-full flex flex-col sm:flex-row items-center gap-4">
                    <div className="w-full sm:w-1/2 h-44">
                      <ResponsiveContainer width="100%" height="100%">
                        <PieChart>
                          <Pie
                            data={riskChartData}
                            cx="50%"
                            cy="50%"
                            innerRadius={42}
                            outerRadius={66}
                            paddingAngle={2}
                            dataKey="value"
                            strokeWidth={0}
                          >
                            {riskChartData.map((entry, idx) => (
                              <Cell key={idx} fill={entry.color} />
                            ))}
                          </Pie>
                          <Tooltip
                            contentStyle={{
                              backgroundColor: "#0f172a",
                              border: "1px solid rgba(6,182,212,0.25)",
                              borderRadius: "8px",
                              fontSize: "12px",
                              color: "#e2e8f0",
                            }}
                          />
                        </PieChart>
                      </ResponsiveContainer>
                    </div>
                    <div className="w-full sm:w-1/2 space-y-2">
                      {riskChartData.map((entry) => (
                        <div key={entry.name} className="flex items-center justify-between text-xs">
                          <div className="flex items-center gap-2">
                            <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: entry.color }} />
                            <span className="text-slate-300">{entry.name}</span>
                          </div>
                          <span className="font-semibold text-slate-200 tabular-nums">{entry.value}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            </div>

            {/* Recent Activity */}
            <div>
              <div className="flex items-center justify-between mb-3">
                <p className="text-xs font-semibold text-slate-500 uppercase tracking-wider">Recent Activity</p>
                <button
                  onClick={() => router.push("/history")}
                  className="text-xs font-medium text-cyan-400 hover:text-cyan-300 transition-colors"
                >
                  View all history →
                </button>
              </div>
              {data.recent.length === 0 ? (
                <div
                  className="rounded-xl p-8 text-center text-slate-500 text-sm"
                  style={{ backgroundColor: "rgba(15,23,42,0.8)", border: "1px solid rgba(6,182,212,0.12)" }}
                >
                  No recent activity
                </div>
              ) : (
                <div
                  className="rounded-xl p-4 sm:p-5"
                  style={{ backgroundColor: "rgba(15,23,42,0.8)", border: "1px solid rgba(6,182,212,0.12)" }}
                >
                  <div className="overflow-x-auto">
                    <table className="w-full text-sm border-collapse">
                      <thead>
                        <tr className="border-b border-cyan-500/15 text-left">
                          <th className="py-2.5 px-3 text-[11px] font-semibold text-slate-500 uppercase tracking-wider">Type</th>
                          <th className="py-2.5 px-3 text-[11px] font-semibold text-slate-500 uppercase tracking-wider">Indicator</th>
                          <th className="py-2.5 px-3 text-[11px] font-semibold text-slate-500 uppercase tracking-wider">Threat Score</th>
                          <th className="py-2.5 px-3 text-[11px] font-semibold text-slate-500 uppercase tracking-wider">Status</th>
                          <th className="py-2.5 px-3 text-[11px] font-semibold text-slate-500 uppercase tracking-wider">Date</th>
                          <th className="py-2.5 px-3"></th>
                        </tr>
                      </thead>
                      <tbody>
                        {data.recent.map((item) => {
                          const rowScore = formatRowScore(item);
                          const statusText = item.insufficient_evidence || !item.risk_level
                            ? "UNKNOWN"
                            : getRiskDisplayLabel(item.risk_level);
                          return (
                            <tr
                              key={item.id}
                              onClick={() => router.push(`/analysis/${item.id}`)}
                              className="border-b border-cyan-500/5 hover:bg-cyan-500/5 cursor-pointer transition-colors"
                            >
                              <td className="py-3 px-3">
                                <div className="flex items-center gap-2">
                                  <TypeIcon type={item.indicator_type} />
                                  <span className="text-xs text-slate-300 whitespace-nowrap">
                                    {getIndicatorTypeLabel(item.indicator_type)}
                                  </span>
                                </div>
                              </td>
                              <td className="py-3 px-3">
                                <span className="font-mono text-xs text-slate-200">
                                  {truncate(item.indicator, 44)}
                                </span>
                              </td>
                              <td className="py-3 px-3 whitespace-nowrap">
                                <span className={`text-xs font-semibold tabular-nums ${rowScore.color}`}>
                                  {rowScore.text}
                                </span>
                              </td>
                              <td className="py-3 px-3">
                                <span className={`inline-flex px-2 py-0.5 rounded border text-[11px] font-semibold ${getRiskBgColor(item.risk_level)}`}>
                                  {statusText}
                                </span>
                              </td>
                              <td className="py-3 px-3 text-xs text-slate-500 whitespace-nowrap">
                                {formatDateTime(item.created_at)}
                              </td>
                              <td className="py-3 px-3 text-right">
                                <span className="text-xs text-cyan-400">View →</span>
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </div>
          </>
        ) : null}
      </div>
    </div>
  );
}
