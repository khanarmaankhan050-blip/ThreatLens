"use client";
import { useEffect, useState } from "react";
import { useParams, useRouter } from "next/navigation";
import { ArrowLeft, Shield, AlertTriangle, Info } from "lucide-react";
import type { AnalysisResult } from "@/lib/types";
import { getAnalysis } from "@/lib/api";
import { ThreatScore } from "@/components/results/ThreatScore";
import { SourceCard } from "@/components/results/SourceCard";
import { WhyThisResult } from "@/components/results/WhyThisResult";
import { getRiskBgColor, getRiskDisplayLabel, getQualityColor, getIndicatorTypeLabel, formatDateTime, truncate } from "@/lib/utils";

export default function AnalysisPage() {
  const params = useParams();
  const router = useRouter();
  const id = params?.id as string;
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!id) return;
    let cancelled = false;

    async function fetchWithRetry() {
      // First attempt
      try {
        const data = await getAnalysis(id);
        if (!cancelled) setResult(data);
        return;
      } catch {
        // First attempt failed — wait 3s and retry once
        // (Handles Neon DB cold-start delays right after analysis completes)
        if (cancelled) return;
        await new Promise((r) => setTimeout(r, 3000));
        if (cancelled) return;
        try {
          const data = await getAnalysis(id);
          if (!cancelled) setResult(data);
        } catch (err2) {
          if (!cancelled) setError(err2 instanceof Error ? err2.message : "Failed to load analysis");
        }
      }
    }

    fetchWithRetry().finally(() => {
      if (!cancelled) setLoading(false);
    });

    return () => { cancelled = true; };
  }, [id]);

  if (loading) {
    return (
      <div className="min-h-screen flex items-center justify-center" style={{ backgroundColor: "var(--background)" }}>
        <div className="flex flex-col items-center gap-4">
          <Shield className="w-10 h-10 animate-pulse" style={{ color: "#06b6d4" }} />
          <p className="text-slate-400">Loading analysis...</p>
        </div>
      </div>
    );
  }

  if (error || !result) {
    return (
      <div className="min-h-screen flex items-center justify-center px-4" style={{ backgroundColor: "var(--background)" }}>
        <div className="text-center">
          <AlertTriangle className="w-10 h-10 text-red-400 mx-auto mb-4" />
          <h2 className="text-xl font-semibold text-slate-200 mb-2">Analysis not found</h2>
          <p className="text-slate-400 mb-6">{error ?? "This analysis record does not exist."}</p>
          <button onClick={() => router.push("/")}
            className="px-4 py-2 rounded-lg text-sm font-medium text-slate-200"
            style={{ backgroundColor: "rgba(6,182,212,0.15)", border: "1px solid rgba(6,182,212,0.3)" }}>
            Return Home
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen grid-bg" style={{ backgroundColor: "var(--background)" }}>
      <div className="max-w-6xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
        {/* Back button */}
        <button onClick={() => router.back()}
          className="flex items-center gap-2 text-sm text-slate-400 hover:text-slate-200 transition-colors mb-6">
          <ArrowLeft className="w-4 h-4" />
          Back
        </button>

        {/* Title */}
        <div className="mb-8">
          <div className="flex items-center gap-2 mb-2">
            <span className="px-2 py-0.5 rounded text-xs font-medium text-cyan-400"
              style={{ backgroundColor: "rgba(6,182,212,0.1)", border: "1px solid rgba(6,182,212,0.2)" }}>
              {getIndicatorTypeLabel(result.indicator_type)}
            </span>
            <span className="text-xs text-slate-500">{formatDateTime(result.created_at)}</span>
          </div>
          <h1 className="text-xl font-bold text-slate-100 break-all">
            {truncate(result.indicator, 100)}
          </h1>
        </div>

        {/* Main score grid */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 mb-8">
          {/* Score chart — takes 1 col */}
          <div className="lg:col-span-1 rounded-2xl p-6 flex flex-col items-center"
            style={{ backgroundColor: "rgba(15, 23, 42, 0.8)", border: "1px solid rgba(6,182,212,0.12)" }}>
            <h2 className="text-sm font-semibold text-slate-400 uppercase tracking-wider mb-4">Threat Score</h2>
            <ThreatScore score={result.score} />
          </div>

          {/* Risk + Quality — takes 2 col */}
          <div className="lg:col-span-2 grid grid-cols-1 sm:grid-cols-2 gap-4">
            {/* Overall risk */}
            <div className="rounded-2xl p-6"
              style={{ backgroundColor: "rgba(15, 23, 42, 0.8)", border: "1px solid rgba(6,182,212,0.12)" }}>
              <p className="text-xs text-slate-400 uppercase tracking-wider mb-3">Overall Risk</p>
              <div className={`inline-flex px-4 py-2 rounded-xl border text-2xl font-bold ${getRiskBgColor(result.score.risk_level)}`}>
                {result.score.insufficient_evidence ? "UNKNOWN" : getRiskDisplayLabel(result.score.risk_level)}
              </div>
              {result.score.insufficient_evidence && (
                <p className="mt-3 text-xs text-gray-500">Insufficient evidence for a meaningful score.</p>
              )}
            </div>

            {/* Analysis quality */}
            <div className="rounded-2xl p-6"
              style={{ backgroundColor: "rgba(15, 23, 42, 0.8)", border: "1px solid rgba(6,182,212,0.12)" }}>
              <p className="text-xs text-slate-400 uppercase tracking-wider mb-3">Analysis Quality</p>
              <p className={`text-2xl font-bold ${getQualityColor(result.score.analysis_quality)}`}>
                {result.score.analysis_quality}
              </p>
              <p className="mt-2 text-xs text-slate-500">
                {result.sources_available} of {result.sources_checked} sources responded
              </p>
            </div>

            {/* Analysis note */}
            {result.analysis_note && (
              <div className="sm:col-span-2 rounded-xl p-4 flex items-start gap-2"
                style={{ backgroundColor: "rgba(6,182,212,0.05)", border: "1px solid rgba(6,182,212,0.15)" }}>
                <Info className="w-4 h-4 text-cyan-400 flex-shrink-0 mt-0.5" />
                <p className="text-sm text-slate-400">{result.analysis_note}</p>
              </div>
            )}
          </div>
        </div>

        {/* Why this result */}
        <div className="mb-8">
          <WhyThisResult evidence={result.evidence} score={result.score} sources={result.sources} analysisNote={result.analysis_note} />
        </div>

        {/* Source cards */}
        {result.sources.length > 0 && (
          <section className="mb-8">
            <h2 className="text-lg font-semibold text-slate-200 mb-4">Intelligence Sources</h2>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
              {result.sources.map((src, i) => (
                <SourceCard key={`${src.source}-${i}`} result={src} />
              ))}
            </div>
          </section>
        )}

        {/* Technical details */}
        {(() => {
          const vt = result.sources.find((s) => s.source === "VirusTotal")?.raw_summary as Record<string, unknown> | null | undefined;
          const abuse = result.sources.find((s) => s.source === "AbuseIPDB")?.raw_summary as Record<string, unknown> | null | undefined;
          const vtVendors = Array.isArray(vt?.flagged_vendors)
            ? (vt.flagged_vendors as Array<{ engine: string; category: string; result: string }>)
            : [];
          const hasNetwork = Boolean(
            vt?.asn || vt?.as_owner || vt?.network || vt?.country || abuse?.isp || abuse?.domain || abuse?.country_code
          );
          const hasTech = Boolean(
            result.dns ||
            result.tls ||
            (result.redirect_chain && result.redirect_chain.length > 0) ||
            result.email_auth ||
            vtVendors.length > 0 ||
            hasNetwork
          );
          if (!hasTech) return null;
          return (
            <section className="mb-8">
              <h2 className="text-lg font-semibold text-slate-200 mb-4">Technical Details</h2>
              <div className="space-y-4">
                {vtVendors.length > 0 && (
                  <DetailPanel title={`VirusTotal Vendor Detections (${vtVendors.length} flagged)`}>
                    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
                      {vtVendors.map((v, i) => (
                        <div
                          key={`${v.engine}-${i}`}
                          className="flex items-center justify-between gap-2 px-3 py-2 rounded-lg text-xs"
                          style={{ backgroundColor: "rgba(2, 8, 23, 0.7)", border: "1px solid rgba(6,182,212,0.1)" }}
                        >
                          <span className="text-slate-300 font-medium truncate">{v.engine}</span>
                          <span className={v.category === "malicious" ? "text-red-400 font-semibold" : "text-yellow-400 font-semibold"}>
                            {v.result}
                          </span>
                        </div>
                      ))}
                    </div>
                  </DetailPanel>
                )}

                {hasNetwork && (
                  <DetailPanel title="Network & Infrastructure">
                    <div className="space-y-2 text-sm">
                      {vt?.asn != null && <Row label="ASN" value={`AS${String(vt.asn)}${vt.as_owner ? ` (${String(vt.as_owner)})` : ""}`} />}
                      {typeof vt?.network === "string" && vt.network && <Row label="Network Range" value={vt.network} />}
                      {(typeof abuse?.isp === "string" || typeof vt?.as_owner === "string") && (
                        <Row label="ISP / Owner" value={String(abuse?.isp ?? vt?.as_owner)} />
                      )}
                      {typeof abuse?.domain === "string" && abuse.domain && <Row label="Domain" value={abuse.domain} />}
                      {(typeof abuse?.country_code === "string" || typeof vt?.country === "string") && (
                        <Row label="Country" value={String(abuse?.country_code ?? vt?.country)} />
                      )}
                      {typeof abuse?.usage_type === "string" && abuse.usage_type && <Row label="Usage Type" value={abuse.usage_type} />}
                    </div>
                  </DetailPanel>
                )}

                {/* DNS */}
                {result.dns && (
                  <DetailPanel title="DNS Records">
                    <DnsTable dns={result.dns} />
                  </DetailPanel>
                )}

                {/* TLS */}
                {result.tls && (
                  <DetailPanel title="TLS Certificate">
                    <TlsTable tls={result.tls} />
                  </DetailPanel>
                )}

                {/* Redirect chain */}
                {result.redirect_chain && result.redirect_chain.length > 0 && (
                  <DetailPanel title={`Redirect Chain (${result.redirect_chain.length} hops)`}>
                    <RedirectTable chain={result.redirect_chain} />
                  </DetailPanel>
                )}

                {/* Email auth */}
                {result.email_auth && (
                  <DetailPanel title="Email Authentication">
                    <EmailAuthTable auth={result.email_auth} />
                  </DetailPanel>
                )}
              </div>
            </section>
          );
        })()}

        {/* Privacy note at bottom */}
        <div className="rounded-xl p-4 text-xs text-slate-500"
          style={{ backgroundColor: "rgba(15, 23, 42, 0.5)", border: "1px solid rgba(6,182,212,0.08)" }}>
          <strong className="text-slate-400">Privacy:</strong> This analysis was conducted using external threat-intelligence APIs.
          Indicators may have been shared with those providers per their privacy policies.
          Raw email content is not stored by default. <a href="/privacy" className="text-slate-400 underline hover:text-slate-300">Learn more</a>
        </div>
      </div>
    </div>
  );
}

function DetailPanel({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="rounded-xl overflow-hidden"
      style={{ border: "1px solid rgba(6,182,212,0.12)", backgroundColor: "rgba(15, 23, 42, 0.8)" }}>
      <div className="px-4 py-3 border-b text-sm font-medium text-slate-300"
        style={{ borderColor: "rgba(6,182,212,0.1)", backgroundColor: "rgba(6,182,212,0.05)" }}>
        {title}
      </div>
      <div className="p-4">{children}</div>
    </div>
  );
}

function DnsTable({ dns }: { dns: NonNullable<AnalysisResult["dns"]> }) {
  const rows: [string, string[]][] = [
    ["A Records", dns.a_records],
    ["AAAA Records", dns.aaaa_records],
    ["MX Records", dns.mx_records],
    ["NS Records", dns.ns_records],
    ["CNAME Records", dns.cname_records],
  ];
  return (
    <div className="space-y-2 text-sm">
      {rows.map(([label, values]) =>
        values.length > 0 ? (
          <div key={label} className="flex gap-4">
            <span className="text-slate-500 w-28 flex-shrink-0">{label}</span>
            <div className="flex flex-col gap-1">
              {values.map((v) => <span key={v} className="font-mono text-xs text-slate-300">{v}</span>)}
            </div>
          </div>
        ) : null
      )}
      {dns.spf_record && (
        <div className="flex gap-4">
          <span className="text-slate-500 w-28">SPF</span>
          <span className="font-mono text-xs text-slate-300 break-all">{dns.spf_record}</span>
        </div>
      )}
      {dns.dmarc_record && (
        <div className="flex gap-4">
          <span className="text-slate-500 w-28">DMARC</span>
          <span className="font-mono text-xs text-slate-300 break-all">{dns.dmarc_record}</span>
        </div>
      )}
      {dns.error && <p className="text-red-400 text-xs">{dns.error}</p>}
    </div>
  );
}

function TlsTable({ tls }: { tls: NonNullable<AnalysisResult["tls"]> }) {
  return (
    <div className="space-y-2 text-sm">
      <Row label="Valid" value={tls.valid ? "✅ Yes" : "❌ No"} color={tls.valid ? "text-green-400" : "text-red-400"} />
      <Row label="Hostname Match" value={tls.hostname_match ? "✅ Yes" : "❌ No"} color={tls.hostname_match ? "text-green-400" : "text-red-400"} />
      {tls.subject && <Row label="Subject" value={tls.subject} />}
      {tls.issuer && <Row label="Issuer" value={tls.issuer} />}
      {tls.not_after && <Row label="Expires" value={new Date(tls.not_after).toLocaleDateString()} />}
      {tls.days_until_expiry !== null && (
        <Row
          label="Days Until Expiry"
          value={`${tls.days_until_expiry} days`}
          color={tls.days_until_expiry < 30 ? "text-yellow-400" : "text-slate-300"}
        />
      )}
      {tls.protocol && <Row label="Protocol" value={tls.protocol} />}
      {tls.error && <p className="text-red-400 text-xs">{tls.error}</p>}
    </div>
  );
}

function RedirectTable({ chain }: { chain: NonNullable<AnalysisResult["redirect_chain"]> }) {
  return (
    <div className="space-y-2">
      {chain.map((hop, i) => (
        <div key={i} className="flex items-start gap-3 text-sm">
          <span className="w-5 h-5 rounded-full flex items-center justify-center text-xs flex-shrink-0 mt-0.5"
            style={{ backgroundColor: "rgba(6,182,212,0.15)", color: "#06b6d4" }}>{i + 1}</span>
          <div>
            <span className="font-mono text-xs text-slate-300 break-all">{hop.url}</span>
            <div className="flex gap-2 mt-0.5">
              <span className={`text-xs ${hop.status_code >= 400 ? "text-red-400" : hop.status_code >= 300 ? "text-yellow-400" : "text-green-400"}`}>
                HTTP {hop.status_code}
              </span>
              <span className="text-xs text-slate-600">{new Date(hop.timestamp).toLocaleTimeString()}</span>
            </div>
          </div>
        </div>
      ))}
    </div>
  );
}

function EmailAuthTable({ auth }: { auth: NonNullable<AnalysisResult["email_auth"]> }) {
  const authColors = {
    PASS: "text-green-400",
    FAIL: "text-red-400",
    SOFTFAIL: "text-yellow-400",
    NEUTRAL: "text-slate-400",
    NONE: "text-slate-400",
  };
  function authColor(v: string | null) {
    if (!v) return "text-slate-500";
    return (authColors as Record<string, string>)[v.toUpperCase()] ?? "text-slate-400";
  }
  return (
    <div className="space-y-2 text-sm">
      {auth.spf && <Row label="SPF" value={auth.spf} color={authColor(auth.spf)} />}
      {auth.dkim && <Row label="DKIM" value={auth.dkim} color={authColor(auth.dkim)} />}
      {auth.dmarc && <Row label="DMARC" value={auth.dmarc} color={authColor(auth.dmarc)} />}
      {auth.from_domain && <Row label="From Domain" value={auth.from_domain} />}
      {auth.reply_to_domain && (
        <Row
          label="Reply-To Domain"
          value={auth.reply_to_domain}
          color={auth.reply_to_mismatch ? "text-yellow-400" : "text-slate-300"}
        />
      )}
      {auth.reply_to_mismatch && (
        <div className="rounded-lg p-3 text-xs"
          style={{ backgroundColor: "rgba(245,158,11,0.1)", border: "1px solid rgba(245,158,11,0.3)", color: "#f59e0b" }}>
          ⚠️ Reply-To domain differs from From domain — this is a suspicious indicator, not proof of fraud.
        </div>
      )}
      {auth.sender_ip && <Row label="Sender IP" value={auth.sender_ip} />}
    </div>
  );
}

function Row({ label, value, color = "text-slate-300" }: { label: string; value: string; color?: string }) {
  return (
    <div className="flex gap-4">
      <span className="text-slate-500 w-32 flex-shrink-0">{label}</span>
      <span className={`font-mono text-xs break-all ${color}`}>{value}</span>
    </div>
  );
}
