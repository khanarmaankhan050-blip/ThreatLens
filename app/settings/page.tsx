"use client";
import { useState, useEffect, useSyncExternalStore } from "react";
import { Settings, Trash2, AlertCircle, CheckCircle } from "lucide-react";

const HISTORY_PREF_KEY = "threatlens_store_history";
const HISTORY_PREF_EVENT = "threatlens-history-pref-changed";

function subscribeHistoryPref(callback: () => void) {
  window.addEventListener("storage", callback);
  window.addEventListener(HISTORY_PREF_EVENT, callback);
  return () => {
    window.removeEventListener("storage", callback);
    window.removeEventListener(HISTORY_PREF_EVENT, callback);
  };
}

function getHistoryPrefSnapshot(): boolean {
  return localStorage.getItem(HISTORY_PREF_KEY) !== "false";
}

const sectionStyle = {
  backgroundColor: "rgba(15,23,42,0.8)",
  border: "1px solid rgba(6,182,212,0.12)",
  borderRadius: "12px",
  padding: "20px 24px",
  marginBottom: "16px",
};

const headingStyle: React.CSSProperties = {
  fontSize: "15px",
  fontWeight: "600",
  color: "#e2e8f0",
  marginBottom: "4px",
};

const subStyle: React.CSSProperties = {
  fontSize: "13px",
  color: "#64748b",
  marginBottom: "16px",
};

type SourceStatus = { service: string; status: string; configured: boolean };

export default function SettingsPage() {
  const [confirmClear, setConfirmClear] = useState(false);
  const [clearStatus, setClearStatus] = useState<"idle" | "success" | "error">("idle");
  const [sources, setSources] = useState<SourceStatus[]>([]);
  const storeHistory = useSyncExternalStore(
    subscribeHistoryPref,
    getHistoryPrefSnapshot,
    () => true
  );

  useEffect(() => {
    let active = true;
    fetch("/api/status")
      .then((r) => r.json())
      .then((d) => { if (active) setSources(d.services ?? []); })
      .catch(() => {});
    return () => { active = false; };
  }, []);

  function toggleStoreHistory(val: boolean) {
    localStorage.setItem(HISTORY_PREF_KEY, String(val));
    window.dispatchEvent(new Event(HISTORY_PREF_EVENT));
  }

  async function clearHistory() {
    try {
      const res = await fetch("/api/history", { method: "DELETE" });
      if (!res.ok) throw new Error();
      setClearStatus("success");
      setConfirmClear(false);
      setTimeout(() => setClearStatus("idle"), 3000);
    } catch {
      setClearStatus("error");
      setConfirmClear(false);
      setTimeout(() => setClearStatus("idle"), 3000);
    }
  }

  function statusColor(status: string) {
    if (status === "ONLINE" || status === "CONFIGURED") return "#10b981";
    if (status === "NOT_CONFIGURED") return "#6b7280";
    if (status === "AVAILABLE_NO_KEY") return "#f59e0b";
    return "#ef4444";
  }

  function statusLabel(status: string) {
    const map: Record<string, string> = {
      ONLINE: "Connected",
      CONFIGURED: "Configured",
      NOT_CONFIGURED: "Not Configured",
      AVAILABLE_NO_KEY: "Connected (Rate Limited)",
      TIMEOUT: "Failed (Timeout)",
      RATE_LIMITED: "Rate Limited",
      UNAVAILABLE: "Failed",
      INVALID_KEY: "Failed (Invalid Key)",
    };
    return map[status] ?? "Failed";
  }

  return (
    <div className="grid-bg" style={{ minHeight: "100vh", backgroundColor: "#020817" }}>
      <div style={{ maxWidth: "720px", margin: "0 auto", padding: "40px 16px" }}>
        {/* Header */}
        <div style={{ display: "flex", alignItems: "center", gap: "10px", marginBottom: "32px" }}>
          <Settings style={{ width: "22px", height: "22px", color: "#06b6d4" }} />
          <div>
            <h1 style={{ fontSize: "24px", fontWeight: "700", color: "#f1f5f9" }}>Settings</h1>
            <p style={{ fontSize: "13px", color: "#64748b", marginTop: "2px" }}>Preferences and configuration</p>
          </div>
        </div>

        {/* Appearance */}
        <div style={sectionStyle}>
          <p style={headingStyle}>Appearance</p>
          <p style={subStyle}>Visual theme</p>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
            <span style={{ fontSize: "14px", color: "#94a3b8" }}>Theme</span>
            <span style={{ fontSize: "13px", fontWeight: "600", color: "#06b6d4", backgroundColor: "rgba(6,182,212,0.1)", border: "1px solid rgba(6,182,212,0.2)", padding: "4px 12px", borderRadius: "8px" }}>
              🌙 Dark
            </span>
          </div>
        </div>

        {/* Privacy Preferences */}
        <div style={sectionStyle}>
          <p style={headingStyle}>Privacy Preferences</p>
          <p style={subStyle}>Control how your analysis data is stored</p>
          <label style={{ display: "flex", alignItems: "center", justifyContent: "space-between", cursor: "pointer" }}>
            <div>
              <span style={{ fontSize: "14px", color: "#e2e8f0" }}>Store analysis history</span>
              <p style={{ fontSize: "12px", color: "#64748b", marginTop: "2px" }}>
                Save analysis results to database for the History page
              </p>
            </div>
            <div
              onClick={() => toggleStoreHistory(!storeHistory)}
              style={{
                width: "44px",
                height: "24px",
                borderRadius: "12px",
                backgroundColor: storeHistory ? "#06b6d4" : "#334155",
                position: "relative",
                cursor: "pointer",
                transition: "background 0.2s",
                flexShrink: 0,
                marginLeft: "16px",
              }}
            >
              <div style={{
                width: "18px",
                height: "18px",
                borderRadius: "50%",
                backgroundColor: "white",
                position: "absolute",
                top: "3px",
                left: storeHistory ? "23px" : "3px",
                transition: "left 0.2s",
              }} />
            </div>
          </label>
        </div>

        {/* API Configuration */}
        <div style={sectionStyle}>
          <p style={headingStyle}>API Configuration</p>
          <p style={subStyle}>Threat intelligence sources status. Add keys via environment variables.</p>
          {sources.length === 0 ? (
            <p style={{ color: "#475569", fontSize: "13px" }}>Loading sources...</p>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
              {sources.map((s) => (
                <div key={s.service} style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
                  <span style={{ fontSize: "14px", color: "#94a3b8" }}>{s.service}</span>
                  <span style={{ fontSize: "12px", fontWeight: "600", color: statusColor(s.status) }}>
                    {statusLabel(s.status)}
                  </span>
                </div>
              ))}
            </div>
          )}
          <div style={{ marginTop: "14px", padding: "10px 12px", borderRadius: "8px", backgroundColor: "rgba(6,182,212,0.05)", border: "1px solid rgba(6,182,212,0.12)" }}>
            <p style={{ fontSize: "12px", color: "#475569" }}>
              API keys are stored as server-side environment variables only. They are never exposed to the browser or returned in API responses.
            </p>
          </div>
        </div>

        {/* History Controls */}
        <div style={sectionStyle}>
          <p style={headingStyle}>History Controls</p>
          <p style={subStyle}>Manage your stored analysis history</p>

          {clearStatus === "success" && (
            <div style={{ display: "flex", alignItems: "center", gap: "8px", padding: "10px 12px", borderRadius: "8px", backgroundColor: "rgba(16,185,129,0.1)", border: "1px solid rgba(16,185,129,0.2)", marginBottom: "14px" }}>
              <CheckCircle style={{ width: "14px", height: "14px", color: "#10b981" }} />
              <span style={{ fontSize: "13px", color: "#10b981" }}>History cleared successfully.</span>
            </div>
          )}
          {clearStatus === "error" && (
            <div style={{ display: "flex", alignItems: "center", gap: "8px", padding: "10px 12px", borderRadius: "8px", backgroundColor: "rgba(239,68,68,0.1)", border: "1px solid rgba(239,68,68,0.2)", marginBottom: "14px" }}>
              <AlertCircle style={{ width: "14px", height: "14px", color: "#ef4444" }} />
              <span style={{ fontSize: "13px", color: "#ef4444" }}>Failed to clear history.</span>
            </div>
          )}

          {!confirmClear ? (
            <button
              onClick={() => setConfirmClear(true)}
              style={{ display: "flex", alignItems: "center", gap: "8px", padding: "10px 16px", borderRadius: "10px", fontSize: "14px", fontWeight: "500", backgroundColor: "rgba(239,68,68,0.08)", color: "#ef4444", border: "1px solid rgba(239,68,68,0.2)", cursor: "pointer", transition: "background 0.2s" }}
            >
              <Trash2 style={{ width: "15px", height: "15px" }} />
              Clear All History
            </button>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
              <p style={{ fontSize: "13px", color: "#f87171" }}>
                ⚠️ This will permanently delete all analysis records. Are you sure?
              </p>
              <div style={{ display: "flex", gap: "10px" }}>
                <button
                  onClick={clearHistory}
                  style={{ padding: "8px 16px", borderRadius: "8px", fontSize: "13px", fontWeight: "600", backgroundColor: "#ef4444", color: "white", border: "none", cursor: "pointer" }}
                >
                  Yes, delete all
                </button>
                <button
                  onClick={() => setConfirmClear(false)}
                  style={{ padding: "8px 16px", borderRadius: "8px", fontSize: "13px", color: "#94a3b8", border: "1px solid rgba(100,116,139,0.3)", backgroundColor: "transparent", cursor: "pointer" }}
                >
                  Cancel
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
