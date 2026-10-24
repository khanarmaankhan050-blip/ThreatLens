"use client";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { Shield, Globe, Server, FileText, AlertCircle, Loader2 } from "lucide-react";
import { analyzeIndicator } from "@/lib/api";
import type { AnalysisType } from "@/lib/types";

type TabDef = { id: AnalysisType; label: string; icon: React.ElementType; placeholder: string; isTextarea?: boolean };

const TABS: TabDef[] = [
  { id: "url", label: "URL", icon: Globe, placeholder: "https://example.com/" },
  { id: "ip", label: "IP Address", icon: Server, placeholder: "8.8.8.8" },
  {
    id: "email_message",
    label: "Email Message",
    icon: FileText,
    placeholder: "Paste the complete email message here...\n\nFrom: sender@example.com\nSubject: Urgent — verify your account\nReceived: from mail.example.com...\n\nDear customer, please click the link below...",
    isTextarea: true,
  },
];

export function AnalyzerCard() {
  const router = useRouter();
  const [activeTab, setActiveTab] = useState<AnalysisType>("url");
  const [indicator, setIndicator] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const activeTabDef = TABS.find((t) => t.id === activeTab)!;

  async function handleAnalyze() {
    const trimmed = indicator.trim();
    if (!trimmed) return;
    setError(null);
    setLoading(true);
    try {
      const result = await analyzeIndicator(activeTab, trimmed);
      router.push(`/analysis/${result.id}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Analysis failed. Please try again.");
    } finally {
      setLoading(false);
    }
  }

  function handleKeyDown(e: React.KeyboardEvent) {
    if (e.key === "Enter" && !e.shiftKey && !activeTabDef.isTextarea) {
      e.preventDefault();
      handleAnalyze();
    }
  }

  return (
    <div
      className="w-full max-w-2xl mx-auto rounded-2xl p-px"
      style={{
        background: "linear-gradient(135deg, rgba(6,182,212,0.3), rgba(59,130,246,0.15), rgba(6,182,212,0.08))",
      }}
    >
      <div
        className="rounded-2xl p-6"
        style={{ backgroundColor: "rgba(15, 23, 42, 0.97)", backdropFilter: "blur(12px)" }}
      >
        {/* Tabs */}
        <div
          className="flex gap-1 mb-6 p-1 rounded-xl"
          style={{ backgroundColor: "rgba(2, 8, 23, 0.7)" }}
        >
          {TABS.map((tab) => {
            const Icon = tab.icon;
            const isActive = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                onClick={() => { setActiveTab(tab.id); setIndicator(""); setError(null); }}
                className="flex items-center gap-1.5 px-4 py-2 rounded-lg text-sm font-medium transition-all flex-1 justify-center"
                style={
                  isActive
                    ? { backgroundColor: "rgba(6,182,212,0.2)", color: "#06b6d4", border: "1px solid rgba(6,182,212,0.4)" }
                    : { color: "#64748b", border: "1px solid transparent", cursor: "pointer" }
                }
                aria-selected={isActive}
                role="tab"
              >
                <Icon className="w-3.5 h-3.5 flex-shrink-0" />
                <span className="hidden sm:inline">{tab.label}</span>
              </button>
            );
          })}
        </div>

        {/* Input area */}
        <div className="space-y-3">
          {activeTabDef.isTextarea ? (
            <textarea
              value={indicator}
              onChange={(e) => setIndicator(e.target.value)}
              placeholder={activeTabDef.placeholder}
              rows={8}
              className="w-full rounded-xl px-4 py-3 text-sm font-mono text-slate-200 placeholder-slate-600 outline-none resize-none"
              style={{
                backgroundColor: "rgba(2, 8, 23, 0.8)",
                border: "1px solid rgba(6, 182, 212, 0.2)",
                transition: "border-color 0.2s",
                lineHeight: "1.6",
              }}
              onFocus={(e) => (e.target.style.borderColor = "rgba(6, 182, 212, 0.5)")}
              onBlur={(e) => (e.target.style.borderColor = "rgba(6, 182, 212, 0.2)")}
              aria-label="Paste email message to analyze"
              disabled={loading}
            />
          ) : (
            <input
              type="text"
              value={indicator}
              onChange={(e) => setIndicator(e.target.value)}
              onKeyDown={handleKeyDown}
              placeholder={activeTabDef.placeholder}
              className="w-full rounded-xl px-4 py-3 text-sm text-slate-200 placeholder-slate-600 outline-none"
              style={{
                backgroundColor: "rgba(2, 8, 23, 0.8)",
                border: "1px solid rgba(6, 182, 212, 0.2)",
                transition: "border-color 0.2s",
              }}
              onFocus={(e) => (e.target.style.borderColor = "rgba(6, 182, 212, 0.5)")}
              onBlur={(e) => (e.target.style.borderColor = "rgba(6, 182, 212, 0.2)")}
              aria-label={`Enter ${activeTabDef.label} to analyze`}
              disabled={loading}
              autoComplete="off"
              spellCheck={false}
            />
          )}

          {error && (
            <div
              className="flex items-start gap-2 px-4 py-3 rounded-xl text-sm text-red-300"
              style={{ backgroundColor: "rgba(239, 68, 68, 0.1)", border: "1px solid rgba(239, 68, 68, 0.3)" }}
              role="alert"
            >
              <AlertCircle className="w-4 h-4 mt-0.5 flex-shrink-0" />
              <span>{error}</span>
            </div>
          )}

          <button
            onClick={handleAnalyze}
            disabled={loading || !indicator.trim()}
            className="w-full flex items-center justify-center gap-2 py-3 px-6 rounded-xl font-semibold text-sm transition-all"
            style={
              loading || !indicator.trim()
                ? { backgroundColor: "rgba(6,182,212,0.08)", color: "rgba(6,182,212,0.35)", cursor: "not-allowed", border: "1px solid rgba(6,182,212,0.1)" }
                : { background: "linear-gradient(135deg, #06b6d4, #3b82f6)", color: "white", border: "none", cursor: "pointer", boxShadow: "0 0 24px rgba(6,182,212,0.25)" }
            }
          >
            {loading ? (
              <>
                <Loader2 className="w-4 h-4 animate-spin" />
                Analyzing...
              </>
            ) : (
              <>
                <Shield className="w-4 h-4" />
                Analyze Threat
              </>
            )}
          </button>
        </div>

        <p className="mt-4 text-xs text-slate-600 text-center">
          Submitted indicators may be sent to configured external threat-intelligence services.{" "}
          <a href="/privacy" className="text-slate-500 hover:text-slate-400 underline transition-colors">
            Privacy notice
          </a>
        </p>
      </div>
    </div>
  );
}
