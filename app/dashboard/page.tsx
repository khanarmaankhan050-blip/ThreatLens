"use client";
import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { Globe, Server, FileText, Shield, AlertCircle, CheckCircle, HelpCircle, TrendingUp } from "lucide-react";
import { getIndicatorTypeLabel, truncate, formatDateTime } from "@/lib/utils";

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

const cardStyle = {
  backgroundColor: "rgba(15,23,42,0.8)",
  border: "1px solid rgba(6,182,212,0.12)",
  borderRadius: "12px",
  padding: "20px",
};

function StatCard({ label, value, icon: Icon, color }: { label: string; value: number; icon: React.ElementType; color: string }) {
  return (
    <div style={cardStyle}>
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: "12px" }}>
        <span style={{ fontSize: "13px", color: "#94a3b8" }}>{label}</span>
        <Icon style={{ width: "18px", height: "18px", color }} />
      </div>
      <p style={{ fontSize: "32px", fontWeight: "700", color: "#f1f5f9" }}>{value}</p>
    </div>
  );
}

function RiskBadge({ risk, insufficient }: { risk: string | null; insufficient: boolean }) {
  if (insufficient || !risk) {
    return <span style={{ padding: "2px 8px", borderRadius: "6px", fontSize: "11px", fontWeight: "600", backgroundColor: "rgba(107,114,128,0.15)", color: "#9ca3af", border: "1px solid rgba(107,114,128,0.3)" }}>UNKNOWN</span>;
  }
  const displayLabel = risk === "LOW" ? "SAFE" : risk === "MEDIUM" ? "SUSPICIOUS" : "MALICIOUS";
  const styles: Record<string, { bg: string; color: string; border: string }> = {
    LOW:      { bg: "rgba(16,185,129,0.1)",  color: "#10b981", border: "rgba(16,185,129,0.3)" },
    MEDIUM:   { bg: "rgba(245,158,11,0.1)",  color: "#f59e0b", border: "rgba(245,158,11,0.3)" },
    HIGH:     { bg: "rgba(249,115,22,0.1)",  color: "#f97316", border: "rgba(249,115,22,0.3)" },
    CRITICAL: { bg: "rgba(239,68,68,0.1)",   color: "#ef4444", border: "rgba(239,68,68,0.3)" },
  };
  const s = styles[risk] ?? styles.LOW;
  return (
    <span style={{ padding: "2px 8px", borderRadius: "6px", fontSize: "11px", fontWeight: "600", backgroundColor: s.bg, color: s.color, border: `1px solid ${s.border}` }}>
      {displayLabel}
    </span>
  );
}

function TypeIcon({ type }: { type: string }) {
  const icons: Record<string, React.ElementType> = { url: Globe, ip: Server, email_message: FileText };
  const Icon = icons[type] ?? Shield;
  return <Icon style={{ width: "14px", height: "14px", color: "#06b6d4" }} />;
}

export default function DashboardPage() {
  const router = useRouter();
  const [data, setData] = useState<DashboardData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    fetch("/api/dashboard")
      .then((r) => {
        if (!r.ok) throw new Error("Failed to load dashboard");
        return r.json();
      })
      .then(setData)
      .catch((e) => setError(e instanceof Error ? e.message : "Failed to load dashboard"))
      .finally(() => setLoading(false));
  }, []);

  return (
    <div className="grid-bg" style={{ minHeight: "100vh", backgroundColor: "#020817" }}>
      <div style={{ maxWidth: "1100px", margin: "0 auto", padding: "40px 16px" }}>
        {/* Header */}
        <div style={{ display: "flex", alignItems: "center", gap: "10px", marginBottom: "32px" }}>
          <TrendingUp style={{ width: "22px", height: "22px", color: "#06b6d4" }} />
          <div>
            <h1 style={{ fontSize: "24px", fontWeight: "700", color: "#f1f5f9" }}>Dashboard</h1>
            <p style={{ fontSize: "13px", color: "#64748b", marginTop: "2px" }}>Real statistics from your analysis history</p>
          </div>
        </div>

        {error && (
          <div style={{ backgroundColor: "rgba(239,68,68,0.1)", border: "1px solid rgba(239,68,68,0.2)", borderRadius: "12px", padding: "14px 16px", marginBottom: "24px", display: "flex", alignItems: "center", gap: "8px", color: "#f87171", fontSize: "14px" }}>
            <AlertCircle style={{ width: "16px", height: "16px", flexShrink: 0 }} />
            {error}
          </div>
        )}

        {loading ? (
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(200px, 1fr))", gap: "16px" }}>
            {Array.from({ length: 8 }).map((_, i) => (
              <div key={i} className="shimmer" style={{ ...cardStyle, height: "100px" }} />
            ))}
          </div>
        ) : data && data.total === 0 ? (
          <div style={{ textAlign: "center", padding: "64px 16px" }}>
            <Shield style={{ width: "48px", height: "48px", color: "#334155", margin: "0 auto 16px" }} />
            <p style={{ color: "#64748b", fontSize: "16px", marginBottom: "8px" }}>No analyses yet</p>
            <p style={{ color: "#475569", fontSize: "14px", marginBottom: "24px" }}>Start by analyzing a URL, IP address, or email message.</p>
            <button
              onClick={() => router.push("/")}
              style={{ padding: "10px 20px", borderRadius: "10px", fontSize: "14px", fontWeight: "600", background: "linear-gradient(135deg, #06b6d4, #3b82f6)", color: "white", border: "none", cursor: "pointer" }}
            >
              Start Analyzing
            </button>
          </div>
        ) : data ? (
          <>
            {/* Analysis Type Stats */}
            <div style={{ marginBottom: "24px" }}>
              <p style={{ fontSize: "12px", fontWeight: "600", color: "#475569", textTransform: "uppercase", letterSpacing: "0.08em", marginBottom: "12px" }}>Total Analyses</p>
              <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(180px, 1fr))", gap: "12px" }}>
                <StatCard label="Total" value={data.total} icon={Shield} color="#06b6d4" />
                <StatCard label="URL" value={data.by_type.url} icon={Globe} color="#06b6d4" />
                <StatCard label="IP Address" value={data.by_type.ip} icon={Server} color="#3b82f6" />
                <StatCard label="Email Message" value={data.by_type.email_message} icon={FileText} color="#8b5cf6" />
              </div>
            </div>

            {/* Risk Breakdown */}
            <div style={{ marginBottom: "24px" }}>
              <p style={{ fontSize: "12px", fontWeight: "600", color: "#475569", textTransform: "uppercase", letterSpacing: "0.08em", marginBottom: "12px" }}>Risk Distribution</p>
              <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(180px, 1fr))", gap: "12px" }}>
                <StatCard label="Safe (Low Risk)" value={data.by_risk.safe} icon={CheckCircle} color="#10b981" />
                <StatCard label="Suspicious" value={data.by_risk.suspicious} icon={AlertCircle} color="#f59e0b" />
                <StatCard label="Malicious" value={data.by_risk.malicious} icon={AlertCircle} color="#ef4444" />
                <StatCard label="Unknown / Insufficient" value={data.by_risk.unknown} icon={HelpCircle} color="#6b7280" />
              </div>
            </div>

            {/* Recent Activity */}
            <div>
              <p style={{ fontSize: "12px", fontWeight: "600", color: "#475569", textTransform: "uppercase", letterSpacing: "0.08em", marginBottom: "12px" }}>Recent Activity</p>
              {data.recent.length === 0 ? (
                <div style={{ ...cardStyle, textAlign: "center", padding: "32px", color: "#64748b" }}>No recent activity</div>
              ) : (
                <div style={cardStyle}>
                  <div style={{ overflowX: "auto" }}>
                    <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "13px" }}>
                      <thead>
                        <tr style={{ borderBottom: "1px solid rgba(6,182,212,0.12)" }}>
                          <th style={{ textAlign: "left", padding: "8px 12px", color: "#475569", fontWeight: "600", fontSize: "11px", textTransform: "uppercase", letterSpacing: "0.06em" }}>Type</th>
                          <th style={{ textAlign: "left", padding: "8px 12px", color: "#475569", fontWeight: "600", fontSize: "11px", textTransform: "uppercase", letterSpacing: "0.06em" }}>Indicator</th>
                          <th style={{ textAlign: "left", padding: "8px 12px", color: "#475569", fontWeight: "600", fontSize: "11px", textTransform: "uppercase", letterSpacing: "0.06em" }}>Risk</th>
                          <th style={{ textAlign: "left", padding: "8px 12px", color: "#475569", fontWeight: "600", fontSize: "11px", textTransform: "uppercase", letterSpacing: "0.06em" }}>Time</th>
                          <th style={{ padding: "8px 12px" }}></th>
                        </tr>
                      </thead>
                      <tbody>
                        {data.recent.map((item) => (
                          <tr
                            key={item.id}
                            style={{ borderBottom: "1px solid rgba(6,182,212,0.06)", cursor: "pointer", transition: "background 0.15s" }}
                            onClick={() => router.push(`/analysis/${item.id}`)}
                            onMouseEnter={(e) => (e.currentTarget.style.backgroundColor = "rgba(6,182,212,0.04)")}
                            onMouseLeave={(e) => (e.currentTarget.style.backgroundColor = "transparent")}
                          >
                            <td style={{ padding: "12px 12px" }}>
                              <div style={{ display: "flex", alignItems: "center", gap: "6px" }}>
                                <TypeIcon type={item.indicator_type} />
                                <span style={{ color: "#94a3b8", fontSize: "12px" }}>{getIndicatorTypeLabel(item.indicator_type)}</span>
                              </div>
                            </td>
                            <td style={{ padding: "12px 12px" }}>
                              <span style={{ color: "#cbd5e1", fontFamily: "monospace", fontSize: "12px" }}>
                                {truncate(item.indicator, 45)}
                              </span>
                            </td>
                            <td style={{ padding: "12px 12px" }}>
                              <RiskBadge risk={item.risk_level} insufficient={item.insufficient_evidence} />
                            </td>
                            <td style={{ padding: "12px 12px", color: "#475569", fontSize: "12px", whiteSpace: "nowrap" }}>
                              {formatDateTime(item.created_at)}
                            </td>
                            <td style={{ padding: "12px 12px", textAlign: "right" }}>
                              <span style={{ color: "#06b6d4", fontSize: "11px" }}>View →</span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                  <div style={{ marginTop: "12px", textAlign: "right" }}>
                    <button
                      onClick={() => router.push("/history")}
                      style={{ fontSize: "12px", color: "#06b6d4", background: "none", border: "none", cursor: "pointer" }}
                    >
                      View all history →
                    </button>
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
