"use client";
import { useEffect, useState } from "react";
import { CheckCircle, AlertCircle, Clock, WifiOff, Key, RefreshCw, Shield } from "lucide-react";

type ServiceStatus = {
  service: string;
  status: string;
  last_checked: string;
  response_time_ms: number | null;
  error: string | null;
  configured?: boolean;
};

type StatusResponse = {
  services: ServiceStatus[];
  checked_at: string;
};

function StatusIcon({ status }: { status: string }) {
  switch (status) {
    case "ONLINE": return <CheckCircle className="w-5 h-5 text-green-400" />;
    case "CONFIGURED": return <CheckCircle className="w-5 h-5 text-cyan-400" />;
    case "AVAILABLE_NO_KEY": return <CheckCircle className="w-5 h-5 text-yellow-400" />;
    case "NOT_CONFIGURED": return <Key className="w-5 h-5 text-gray-500" />;
    case "TIMEOUT": return <Clock className="w-5 h-5 text-yellow-400" />;
    case "RATE_LIMITED": return <Clock className="w-5 h-5 text-yellow-400" />;
    case "INVALID_KEY": return <Key className="w-5 h-5 text-red-400" />;
    default: return <WifiOff className="w-5 h-5 text-red-400" />;
  }
}

function statusLabel(status: string): string {
  const labels: Record<string, string> = {
    ONLINE: "Connected",
    CONFIGURED: "Configured",
    AVAILABLE_NO_KEY: "Connected (Rate Limited)",
    NOT_CONFIGURED: "Not Configured",
    TIMEOUT: "Failed (Timeout)",
    RATE_LIMITED: "Rate Limited",
    INVALID_KEY: "Failed (Invalid Key)",
    UNAVAILABLE: "Failed",
    ERROR: "Failed",
    API_ERROR: "Failed",
  };
  return labels[status] ?? "Failed";
}

function statusBadgeStyle(status: string): string {
  switch (status) {
    case "ONLINE":
      return "bg-emerald-500/10 text-emerald-400 border-emerald-500/30";
    case "CONFIGURED":
      return "bg-cyan-500/10 text-cyan-400 border-cyan-500/30";
    case "NOT_CONFIGURED":
      return "bg-slate-500/10 text-slate-400 border-slate-500/30";
    case "TIMEOUT":
    case "RATE_LIMITED":
    case "AVAILABLE_NO_KEY":
      return "bg-amber-500/10 text-amber-400 border-amber-500/30";
    default:
      return "bg-red-500/10 text-red-400 border-red-500/30";
  }
}

export default function StatusPage() {
  const [data, setData] = useState<StatusResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  async function refresh() {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch("/api/status");
      if (!res.ok) throw new Error("Failed to fetch status");
      setData(await res.json());
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to fetch status");
    }
    setLoading(false);
  }

  useEffect(() => {
    let active = true;
    fetch("/api/status")
      .then((res) => {
        if (!res.ok) throw new Error("Failed to fetch status");
        return res.json();
      })
      .then((json) => { if (active) setData(json); })
      .catch((e) => { if (active) setError(e instanceof Error ? e.message : "Failed to fetch status"); })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, []);

  const services = data?.services ?? [];

  return (
    <div className="grid-bg" style={{ minHeight: "100vh", backgroundColor: "#020817" }}>
      <div className="max-w-5xl mx-auto px-4 sm:px-6 lg:px-8 py-10">
        <div className="flex items-center justify-between mb-8">
          <div>
            <div className="flex items-center gap-2 mb-1">
              <Shield className="w-5 h-5" style={{ color: "#06b6d4" }} />
              <h1 className="text-2xl font-bold text-slate-100">API Status</h1>
            </div>
            <p className="text-sm text-slate-500">
              Real-time status of connected threat intelligence sources
            </p>
          </div>
          <button
            onClick={refresh}
            disabled={loading}
            className="flex items-center gap-2 px-3 py-2 rounded-lg text-sm text-slate-300 transition-colors"
            style={{ backgroundColor: "rgba(6,182,212,0.1)", border: "1px solid rgba(6,182,212,0.2)" }}
          >
            <RefreshCw className={`w-4 h-4 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </button>
        </div>

        {error && (
          <div
            className="rounded-xl p-4 mb-6 text-sm text-red-400 flex items-center gap-2"
            style={{ backgroundColor: "rgba(239,68,68,0.1)", border: "1px solid rgba(239,68,68,0.2)" }}
          >
            <AlertCircle className="w-4 h-4" />
            {error}
          </div>
        )}

        {data && (
          <p className="text-xs text-slate-600 mb-4">
            Last checked: {new Date(data.checked_at).toLocaleString()}
          </p>
        )}

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 mb-8">
          {loading && !data
            ? Array.from({ length: 4 }).map((_, i) => (
                <div
                  key={i}
                  className="rounded-xl p-5 shimmer"
                  style={{ height: "130px", backgroundColor: "rgba(15,23,42,0.8)", border: "1px solid rgba(6,182,212,0.12)" }}
                />
              ))
            : services.map((s) => (
                <div
                  key={s.service}
                  className="rounded-xl p-5 flex flex-col justify-between gap-3"
                  style={{ backgroundColor: "rgba(15,23,42,0.8)", border: "1px solid rgba(6,182,212,0.12)" }}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-slate-100 text-base">{s.service}</span>
                    <StatusIcon status={s.status} />
                  </div>
                  <div className="flex items-center justify-between gap-2 flex-wrap">
                    <span className={`inline-flex px-2.5 py-1 rounded-lg border text-xs font-semibold ${statusBadgeStyle(s.status)}`}>
                      {statusLabel(s.status)}
                    </span>
                    {s.response_time_ms !== null && (
                      <span className="text-xs text-slate-400 font-mono">{s.response_time_ms} ms</span>
                    )}
                  </div>
                  {s.error && s.status !== "NOT_CONFIGURED" && s.status !== "AVAILABLE_NO_KEY" && (
                    <p className="text-xs text-red-400">{s.error}</p>
                  )}
                  {s.status === "NOT_CONFIGURED" && (
                    <p className="text-xs text-slate-500">
                      Configure server environment variable to activate this integration.
                    </p>
                  )}
                  {s.status === "AVAILABLE_NO_KEY" && (
                    <p className="text-xs text-amber-400">Anonymous access active (rate limited).</p>
                  )}
                </div>
              ))}
        </div>

        <div
          className="rounded-xl p-4 text-sm"
          style={{ backgroundColor: "rgba(6,182,212,0.05)", border: "1px solid rgba(6,182,212,0.15)" }}
        >
          <p className="text-slate-400">
            <strong className="text-slate-300">Note:</strong> Status reflects actual API health checks or API key presence.
            &ldquo;Not Configured&rdquo; means the API key environment variable is not set.
            Analysis proceeds with available sources only — results are never fabricated.
          </p>
        </div>
      </div>
    </div>
  );
}
