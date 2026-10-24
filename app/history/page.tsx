"use client";
import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { Trash2, ExternalLink, Clock, Shield } from "lucide-react";
import { getHistory, deleteHistory, type HistoryItem } from "@/lib/api";
import { getRiskBgColor, getRiskDisplayLabel, getIndicatorTypeLabel, formatDateTime } from "@/lib/utils";

export default function HistoryPage() {
  const router = useRouter();
  const [items, setItems] = useState<HistoryItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [deleting, setDeleting] = useState<string | null>(null);

  useEffect(() => {
    getHistory(1, 50)
      .then((r) => setItems(r.items))
      .catch((e) => setError(e instanceof Error ? e.message : "Failed to load history"))
      .finally(() => setLoading(false));
  }, []);

  async function handleDelete(id: string) {
    setDeleting(id);
    try {
      await deleteHistory(id);
      setItems((prev) => prev.filter((i) => i.id !== id));
    } catch {
      // ignore
    }
    setDeleting(null);
  }

  function getRiskLabel(item: HistoryItem): string {
    if (item.insufficient_evidence || !item.risk_level) return "UNKNOWN";
    return getRiskDisplayLabel(item.risk_level);
  }

  return (
    <div className="min-h-screen grid-bg" style={{ backgroundColor: "#020817" }}>
      <div className="max-w-5xl mx-auto px-4 sm:px-6 lg:px-8 py-10">
        <div className="flex items-center justify-between mb-8">
          <div className="flex items-center gap-2">
            <Clock className="w-5 h-5" style={{ color: "#06b6d4" }} />
            <div>
              <h1 className="text-2xl font-bold text-slate-100">Analysis History</h1>
              <p className="text-sm text-slate-500 mt-0.5">Past threat analyses — most recent first</p>
            </div>
          </div>
          <span className="text-sm text-slate-500">
            {items.length} record{items.length !== 1 ? "s" : ""}
          </span>
        </div>

        {loading && (
          <div className="text-center py-16 text-slate-400">Loading history...</div>
        )}

        {error && (
          <div className="rounded-xl p-4 text-sm text-red-400"
            style={{ backgroundColor: "rgba(239,68,68,0.1)", border: "1px solid rgba(239,68,68,0.2)" }}>
            {error}
          </div>
        )}

        {!loading && items.length === 0 && (
          <div className="text-center py-16">
            <Shield className="w-12 h-12 mx-auto mb-4" style={{ color: "#334155" }} />
            <p className="text-slate-400 mb-2">No analyses yet</p>
            <p className="text-slate-500 text-sm mb-4">Submit a URL, IP address, or email message to get started.</p>
            <button onClick={() => router.push("/")} className="px-4 py-2 rounded-lg text-sm text-cyan-400"
              style={{ border: "1px solid rgba(6,182,212,0.3)", backgroundColor: "rgba(6,182,212,0.1)" }}>
              Start Analyzing
            </button>
          </div>
        )}

        {items.length > 0 && (
          <div className="space-y-3">
            {items.map((item) => (
              <div key={item.id}
                className="rounded-xl p-4 flex items-center gap-4 cursor-pointer transition-all"
                style={{ backgroundColor: "rgba(15,23,42,0.8)", border: "1px solid rgba(6,182,212,0.12)" }}
                onClick={() => router.push(`/analysis/${item.id}`)}
                role="button"
                tabIndex={0}
                onKeyDown={(e) => e.key === "Enter" && router.push(`/analysis/${item.id}`)}
                onMouseEnter={(e) => (e.currentTarget.style.borderColor = "rgba(6,182,212,0.3)")}
                onMouseLeave={(e) => (e.currentTarget.style.borderColor = "rgba(6,182,212,0.12)")}
              >
                {/* Type badge */}
                <span className="px-2 py-0.5 rounded text-xs text-cyan-400 flex-shrink-0"
                  style={{ backgroundColor: "rgba(6,182,212,0.1)", border: "1px solid rgba(6,182,212,0.2)" }}>
                  {getIndicatorTypeLabel(item.indicator_type)}
                </span>

                {/* Indicator */}
                <div className="flex-1 min-w-0">
                  <p className="text-sm text-slate-200 truncate font-mono">{item.indicator}</p>
                  <p className="text-xs text-slate-500 mt-0.5">{formatDateTime(item.created_at)}</p>
                </div>

                {/* Score mini bars */}
                {item.safe_score !== null && !item.insufficient_evidence && (
                  <div className="hidden sm:flex items-center gap-1 flex-shrink-0">
                    <MiniBar value={item.safe_score ?? 0} color="#10b981" label="Safe" />
                    <MiniBar value={item.suspicious_score ?? 0} color="#f59e0b" label="Suspicious" />
                    <MiniBar value={item.malicious_score ?? 0} color="#ef4444" label="Malicious" />
                  </div>
                )}

                {/* Risk badge — show SAFE/SUSPICIOUS/MALICIOUS/UNKNOWN */}
                <span className={`px-2 py-1 rounded border text-xs font-semibold flex-shrink-0 ${getRiskBgColor(item.risk_level)}`}>
                  {getRiskLabel(item)}
                </span>

                {/* Actions */}
                <div className="flex items-center gap-2" onClick={(e) => e.stopPropagation()}>
                  <ExternalLink className="w-4 h-4 text-slate-600" />
                  <button
                    onClick={(e) => { e.stopPropagation(); handleDelete(item.id); }}
                    disabled={deleting === item.id}
                    className="p-1 rounded text-slate-600 hover:text-red-400 transition-colors"
                    aria-label="Delete this analysis record"
                  >
                    <Trash2 className="w-4 h-4" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

function MiniBar({ value, color, label }: { value: number; color: string; label: string }) {
  return (
    <div title={`${label}: ${value}%`} className="flex flex-col items-center gap-0.5">
      <div className="w-1.5 rounded-full" style={{ height: "24px", backgroundColor: "rgba(30,41,59,0.8)" }}>
        <div className="w-full rounded-full" style={{ height: `${value}%`, backgroundColor: color, marginTop: `${100 - value}%` }} />
      </div>
    </div>
  );
}
