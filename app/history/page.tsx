"use client";
import { useEffect, useState, useMemo } from "react";
import { useRouter } from "next/navigation";
import { Trash2, ExternalLink, Clock, Shield, Search, AlertCircle, Globe, Server, FileText, Loader2 } from "lucide-react";
import { getHistory, deleteHistory, type HistoryItem } from "@/lib/api";
import { getRiskBgColor, getRiskDisplayLabel, getIndicatorTypeLabel, formatDateTime } from "@/lib/utils";

type FilterType = "all" | "ip" | "url" | "email_message";

function formatPrimaryScore(item: HistoryItem): { label: string; color: string } {
  if (item.insufficient_evidence || item.safe_score === null) {
    return { label: "N/A", color: "text-slate-500" };
  }
  const safe = Math.round(item.safe_score ?? 0);
  const sus = Math.round(item.suspicious_score ?? 0);
  const mal = Math.round(item.malicious_score ?? 0);

  if ((item.risk_level === "HIGH" || item.risk_level === "CRITICAL") && mal > 0) {
    return { label: `${mal}% Malicious`, color: "text-red-400" };
  }
  if (item.risk_level === "MEDIUM" || ((item.risk_level === "HIGH" || item.risk_level === "CRITICAL") && sus > 0)) {
    return { label: `${sus}% Suspicious`, color: "text-amber-400" };
  }
  return { label: `${safe}% Clean`, color: "text-emerald-400" };
}

function TypeIcon({ type }: { type: string }) {
  if (type === "url") return <Globe className="w-3.5 h-3.5 text-cyan-400" />;
  if (type === "ip") return <Server className="w-3.5 h-3.5 text-blue-400" />;
  return <FileText className="w-3.5 h-3.5 text-purple-400" />;
}

export default function HistoryPage() {
  const router = useRouter();
  const [items, setItems] = useState<HistoryItem[]>([]);
  const [totalCount, setTotalCount] = useState<number>(0);
  const [page, setPage] = useState<number>(1);
  const [hasMore, setHasMore] = useState<boolean>(false);
  const [loadingMore, setLoadingMore] = useState<boolean>(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [deleteError, setDeleteError] = useState<string | null>(null);
  const [deleting, setDeleting] = useState<string | null>(null);
  const [filterType, setFilterType] = useState<FilterType>("all");
  const [searchQuery, setSearchQuery] = useState("");

  useEffect(() => {
    let active = true;
    getHistory(1, 20)
      .then((r) => {
        if (!active) return;
        setItems(r.items);
        setTotalCount(r.total ?? r.items.length);
        setHasMore(Boolean(r.has_more));
        setPage(1);
      })
      .catch((e) => {
        if (active) setError(e instanceof Error ? e.message : "Failed to load scan history");
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => { active = false; };
  }, []);

  async function handleLoadMore() {
    if (loadingMore || !hasMore) return;
    const nextPage = page + 1;
    setLoadingMore(true);
    try {
      const r = await getHistory(nextPage, 20);
      setItems((prev) => [...prev, ...r.items]);
      setTotalCount(r.total ?? totalCount);
      setHasMore(Boolean(r.has_more));
      setPage(nextPage);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load more history");
    } finally {
      setLoadingMore(false);
    }
  }

  async function handleDelete(id: string) {
    setDeleting(id);
    setDeleteError(null);
    try {
      await deleteHistory(id);
      setItems((prev) => prev.filter((i) => i.id !== id));
      setTotalCount((prev) => Math.max(0, prev - 1));
    } catch (e) {
      setDeleteError(e instanceof Error ? e.message : "Failed to delete scan record. Please try again.");
    } finally {
      setDeleting(null);
    }
  }

  function getRiskLabel(item: HistoryItem): string {
    if (item.insufficient_evidence || !item.risk_level) return "UNKNOWN";
    return getRiskDisplayLabel(item.risk_level);
  }

  const filteredItems = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return items.filter((item) => {
      if (filterType !== "all" && item.indicator_type !== filterType) return false;
      if (q && !item.indicator.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [items, filterType, searchQuery]);

  const filterTabs: Array<{ id: FilterType; label: string }> = [
    { id: "all", label: "All Scans" },
    { id: "ip", label: "IP Addresses" },
    { id: "url", label: "URLs" },
    { id: "email_message", label: "Emails" },
  ];

  return (
    <div className="min-h-screen grid-bg" style={{ backgroundColor: "#020817" }}>
      <div className="max-w-5xl mx-auto px-4 sm:px-6 lg:px-8 py-10">
        {/* Header */}
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 mb-6">
          <div className="flex items-center gap-2.5">
            <Clock className="w-5 h-5 text-cyan-400 flex-shrink-0" />
            <div>
              <h1 className="text-2xl font-bold text-slate-100">Scan History</h1>
              <p className="text-sm text-slate-500 mt-0.5">
                Previously analyzed IP addresses, URLs, and email messages
              </p>
            </div>
          </div>
          <span className="text-sm text-slate-400 self-start sm:self-auto px-3 py-1 rounded-lg bg-slate-900/70 border border-cyan-500/15">
            {filteredItems.length} shown ({totalCount} total)
          </span>
        </div>

        {/* Filters + Search */}
        {!loading && items.length > 0 && (
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 mb-6">
            <div className="flex flex-wrap gap-1.5">
              {filterTabs.map((tab) => {
                const active = filterType === tab.id;
                return (
                  <button
                    key={tab.id}
                    onClick={() => setFilterType(tab.id)}
                    className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-colors border ${
                      active
                        ? "bg-cyan-500/15 text-cyan-400 border-cyan-500/40"
                        : "bg-slate-900/60 text-slate-400 border-slate-800 hover:text-slate-200"
                    }`}
                  >
                    {tab.label}
                  </button>
                );
              })}
            </div>
            <div className="relative w-full md:w-64">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Filter by IP or URL..."
                aria-label="Filter scan history"
                className="w-full pl-8 pr-3 py-1.5 rounded-lg text-xs text-slate-200 placeholder-slate-500 outline-none bg-slate-900/80 border border-cyan-500/20 focus:border-cyan-400/50"
              />
            </div>
          </div>
        )}

        {loading && (
          <div className="space-y-3">
            {Array.from({ length: 4 }).map((_, i) => (
              <div
                key={i}
                className="rounded-xl p-4 h-16 shimmer"
                style={{ backgroundColor: "rgba(15,23,42,0.8)", border: "1px solid rgba(6,182,212,0.12)" }}
              />
            ))}
          </div>
        )}

        {error && (
          <div
            className="rounded-xl p-4 text-sm text-red-400 flex items-center gap-2 mb-4"
            style={{ backgroundColor: "rgba(239,68,68,0.1)", border: "1px solid rgba(239,68,68,0.2)" }}
          >
            <AlertCircle className="w-4 h-4 flex-shrink-0" />
            {error}
          </div>
        )}

        {deleteError && (
          <div
            className="rounded-xl p-3 text-xs text-red-400 flex items-center gap-2 mb-4"
            style={{ backgroundColor: "rgba(239,68,68,0.1)", border: "1px solid rgba(239,68,68,0.2)" }}
          >
            <AlertCircle className="w-4 h-4 flex-shrink-0" />
            {deleteError}
          </div>
        )}

        {!loading && !error && items.length === 0 && (
          <div className="text-center py-16">
            <Shield className="w-12 h-12 mx-auto mb-4 text-slate-700" />
            <p className="text-slate-300 font-medium mb-2">No scan history yet</p>
            <p className="text-slate-500 text-sm mb-5">Submit an IP address, URL, or email message to get started.</p>
            <button
              onClick={() => router.push("/")}
              className="px-4 py-2 rounded-lg text-sm font-medium text-cyan-400"
              style={{ border: "1px solid rgba(6,182,212,0.3)", backgroundColor: "rgba(6,182,212,0.1)" }}
            >
              Start Analyzing
            </button>
          </div>
        )}

        {!loading && items.length > 0 && filteredItems.length === 0 && (
          <div className="text-center py-12 rounded-xl bg-slate-900/50 border border-slate-800">
            <p className="text-slate-400 text-sm">No matching scan records found.</p>
          </div>
        )}

        {filteredItems.length > 0 && (
          <div className="space-y-3">
            {filteredItems.map((item) => {
              const primaryScore = formatPrimaryScore(item);
              return (
                <div
                  key={item.id}
                  className="rounded-xl p-4 flex flex-col sm:flex-row sm:items-center gap-3 sm:gap-4 cursor-pointer transition-all"
                  style={{ backgroundColor: "rgba(15,23,42,0.8)", border: "1px solid rgba(6,182,212,0.12)" }}
                  onClick={() => router.push(`/analysis/${item.id}`)}
                  role="button"
                  tabIndex={0}
                  onKeyDown={(e) => e.key === "Enter" && router.push(`/analysis/${item.id}`)}
                  onMouseEnter={(e) => (e.currentTarget.style.borderColor = "rgba(6,182,212,0.35)")}
                  onMouseLeave={(e) => (e.currentTarget.style.borderColor = "rgba(6,182,212,0.12)")}
                >
                  {/* Top row on mobile / left on desktop */}
                  <div className="flex items-center gap-3 flex-1 min-w-0">
                    <span
                      className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs text-cyan-400 flex-shrink-0"
                      style={{ backgroundColor: "rgba(6,182,212,0.1)", border: "1px solid rgba(6,182,212,0.2)" }}
                    >
                      <TypeIcon type={item.indicator_type} />
                      {getIndicatorTypeLabel(item.indicator_type)}
                    </span>

                    <div className="flex-1 min-w-0">
                      <p className="text-sm text-slate-100 truncate font-mono">{item.indicator}</p>
                      <p className="text-xs text-slate-500 mt-0.5">{formatDateTime(item.created_at)}</p>
                    </div>
                  </div>

                  {/* Right side: Score + Status + Actions */}
                  <div className="flex items-center justify-between sm:justify-end gap-3 flex-shrink-0 pt-2 sm:pt-0 border-t sm:border-t-0 border-slate-800/80">
                    <div className="flex items-center gap-2.5">
                      {item.safe_score !== null && !item.insufficient_evidence && (
                        <div className="hidden md:flex items-center gap-1">
                          <MiniBar value={item.safe_score ?? 0} color="#10b981" label="Clean" />
                          <MiniBar value={item.suspicious_score ?? 0} color="#f59e0b" label="Suspicious" />
                          <MiniBar value={item.malicious_score ?? 0} color="#ef4444" label="Malicious" />
                        </div>
                      )}
                      <span className={`text-xs font-semibold tabular-nums ${primaryScore.color}`}>
                        {primaryScore.label}
                      </span>
                    </div>

                    <span className={`px-2.5 py-1 rounded-md border text-xs font-semibold ${getRiskBgColor(item.risk_level)}`}>
                      {getRiskLabel(item)}
                    </span>

                    <div className="flex items-center gap-1.5" onClick={(e) => e.stopPropagation()}>
                      <button
                        onClick={() => router.push(`/analysis/${item.id}`)}
                        className="p-1.5 rounded-md text-slate-400 hover:text-cyan-400 hover:bg-cyan-500/10 transition-colors"
                        aria-label="View scan details"
                        title="View scan details"
                      >
                        <ExternalLink className="w-4 h-4" />
                      </button>
                      <button
                        onClick={(e) => { e.stopPropagation(); handleDelete(item.id); }}
                        disabled={deleting === item.id}
                        className="p-1.5 rounded-md text-slate-400 hover:text-red-400 hover:bg-red-500/10 transition-colors disabled:opacity-50"
                        aria-label="Delete this analysis record"
                        title="Delete record"
                      >
                        {deleting === item.id ? (
                          <Loader2 className="w-4 h-4 animate-spin" />
                        ) : (
                          <Trash2 className="w-4 h-4" />
                        )}
                      </button>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        )}

        {!loading && hasMore && (
          <div className="mt-6 flex justify-center">
            <button
              onClick={handleLoadMore}
              disabled={loadingMore}
              className="flex items-center gap-2 px-5 py-2.5 rounded-xl text-xs font-semibold text-cyan-400 transition-colors disabled:opacity-50"
              style={{ backgroundColor: "rgba(6,182,212,0.1)", border: "1px solid rgba(6,182,212,0.25)" }}
            >
              {loadingMore && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
              {loadingMore ? "Loading..." : `Load More (${Math.max(0, totalCount - items.length)} remaining)`}
            </button>
          </div>
        )}
      </div>
    </div>
  );
}

function MiniBar({ value, color, label }: { value: number; color: string; label: string }) {
  return (
    <div title={`${label}: ${Math.round(value)}%`} className="flex flex-col items-center gap-0.5">
      <div className="w-1.5 rounded-full overflow-hidden" style={{ height: "22px", backgroundColor: "rgba(30,41,59,0.8)" }}>
        <div className="w-full rounded-full" style={{ height: `${value}%`, backgroundColor: color, marginTop: `${100 - value}%` }} />
      </div>
    </div>
  );
}
