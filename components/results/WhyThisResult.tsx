import type { EvidenceItem, ScoreResult, SourceResult } from "@/lib/types";
import { getEvidenceIcon, formatTimeOnly, getRiskDisplayLabel } from "@/lib/utils";

interface WhyThisResultProps {
  evidence: EvidenceItem[];
  score: ScoreResult;
  sources: SourceResult[];
  analysisNote: string | null;
}

// Build a plain-English summary paragraph explaining the result.
function buildSummary(
  evidence: EvidenceItem[],
  score: ScoreResult,
  sources: SourceResult[]
): string {
  const malicious = evidence.filter((e) => e.evidence_type === "malicious");
  const suspicious = evidence.filter((e) => e.evidence_type === "suspicious");
  const benign = evidence.filter((e) => e.evidence_type === "benign");

  // Source availability breakdown
  const responded = sources.filter((s) =>
    ["ANALYZED", "NO_MATCH", "NOT_LISTED"].includes(s.status)
  );
  const failed = sources.filter((s) =>
    ["ERROR", "API_ERROR", "TIMEOUT", "RATE_LIMITED", "INVALID_KEY"].includes(s.status)
  );
  const notConfigured = sources.filter((s) => s.status === "NOT_CONFIGURED");

  // Gemini-specific source
  const geminiSrc = sources.find((s) => s.source === "GeminiAI");
  const geminiOk =
    geminiSrc?.status === "ANALYZED" && geminiSrc.finding != null;
  const geminiFailed =
    geminiSrc &&
    ["ERROR", "API_ERROR", "TIMEOUT", "RATE_LIMITED", "INVALID_KEY"].includes(
      geminiSrc.status
    );

  const parts: string[] = [];

  // 1 — Overall verdict sentence
  if (score.insufficient_evidence) {
    const contentSrc = sources.find((s) => s.source === "ContentAnalysis");
    if (contentSrc && malicious.length === 0 && suspicious.length === 0) {
      parts.push(
        "No phishing or malicious indicators were detected in the email headers or body, but insufficient external reputation evidence was available to classify this message as LOW RISK."
      );
    } else {
      parts.push(
        "The analysis collected insufficient evidence to determine a meaningful risk level."
      );
    }
  } else {
    const label = getRiskDisplayLabel(score.risk_level);
    if (malicious.length > 0 && suspicious.length > 0) {
      parts.push(
        `This indicator was classified as ${label} based on ${malicious.length} confirmed malicious ` +
          `finding${malicious.length !== 1 ? "s" : ""} and ${suspicious.length} suspicious ` +
          `indicator${suspicious.length !== 1 ? "s" : ""} from threat intelligence sources.`
      );
    } else if (malicious.length > 0) {
      parts.push(
        `This indicator was classified as ${label} based on ${malicious.length} confirmed malicious ` +
          `finding${malicious.length !== 1 ? "s" : ""} from threat intelligence sources.`
      );
    } else if (suspicious.length > 0) {
      parts.push(
        `This indicator was classified as ${label} based on ${suspicious.length} suspicious ` +
          `indicator${suspicious.length !== 1 ? "s" : ""} — no confirmed malicious evidence was found.`
      );
    } else if (benign.length > 0) {
      const cleanCount = responded.length > 0 ? responded.length : benign.length;
      parts.push(
        `This indicator received a ${label} classification — all ${cleanCount} checked source${cleanCount !== 1 ? "s" : ""} returned clean results with no suspicious or malicious evidence detected.`
      );
    } else {
      parts.push(
        `This indicator was classified as ${label} based on the available threat-intelligence data.`
      );
    }
  }

  // 2 — Source availability
  if (responded.length > 0 || failed.length > 0 || notConfigured.length > 0) {
    const sourceParts: string[] = [];
    if (responded.length > 0) {
      sourceParts.push(
        `${responded.length} source${responded.length !== 1 ? "s" : ""} responded successfully`
      );
    }
    if (failed.length > 0) {
      const failNames = failed.map((s) => s.source).join(", ");
      sourceParts.push(
        `${failed.length} source${failed.length !== 1 ? "s" : ""} failed or timed out (${failNames})`
      );
    }
    if (notConfigured.length > 0) {
      sourceParts.push(
        `${notConfigured.length} source${notConfigured.length !== 1 ? "s" : ""} not configured`
      );
    }
    parts.push(sourceParts.join("; ") + ".");
  }

  // 3 — Gemini AI status
  if (geminiOk && geminiSrc) {
    const verdict = geminiSrc.raw_summary?.verdict as string | undefined;
    if (verdict) {
      parts.push(
        `Gemini AI completed analysis and returned a "${verdict}" verdict, which contributed to the score.`
      );
    }
  } else if (geminiFailed && geminiSrc) {
    const statusLabel: Record<string, string> = {
      INVALID_KEY: "an invalid API key",
      RATE_LIMITED: "a rate limit / server overload",
      TIMEOUT: "a timeout",
      ERROR: "a network error",
      API_ERROR: "an API error",
    };
    const reason = statusLabel[geminiSrc.status] ?? "an error";
    parts.push(
      `Gemini AI analysis was unavailable due to ${reason} — its verdict was not included in the score.`
    );
  }

  // 4 — Missing sources caveat
  if (failed.length > 0 || notConfigured.length > 0) {
    parts.push(
      "Sources that did not respond are treated as missing data, not as clean evidence — this may affect analysis completeness."
    );
  }

  return parts.join(" ");
}

interface SourceFindingSummary {
  source: string;
  tone: "malicious" | "suspicious" | "clean" | "unavailable";
  text: string;
}

function summarizeSource(src: SourceResult): SourceFindingSummary {
  const raw = (src.raw_summary ?? {}) as Record<string, unknown>;
  const okStatuses = ["ANALYZED", "NO_MATCH", "NOT_LISTED"];

  if (!okStatuses.includes(src.status)) {
    const reasonMap: Record<string, string> = {
      NOT_CONFIGURED: "API key not configured — source was skipped.",
      INVALID_KEY: "API key invalid or unauthorized — no data retrieved.",
      RATE_LIMITED: "Rate limit exceeded — source unavailable for this check.",
      TIMEOUT: "Request timed out — no data retrieved.",
      ERROR: "Network error — source unavailable.",
      API_ERROR: "API error — source unavailable.",
    };
    return {
      source: src.source,
      tone: "unavailable",
      text: src.error ?? reasonMap[src.status] ?? "Data unavailable for this source.",
    };
  }

  if (src.source === "VirusTotal") {
    if (src.finding === "not_found") {
      return {
        source: "VirusTotal",
        tone: "unavailable",
        text: "Indicator was not found in VirusTotal database (reputation unknown — not treated as clean).",
      };
    }
    const mal = typeof raw.malicious === "number" ? raw.malicious : 0;
    const sus = typeof raw.suspicious === "number" ? raw.suspicious : 0;
    const harm = typeof raw.harmless === "number" ? raw.harmless : 0;
    const undet = typeof raw.undetected === "number" ? raw.undetected : 0;
    const total = typeof raw.total_engines === "number" ? raw.total_engines : mal + sus + harm + undet;
    if (total === 0) {
      return {
        source: "VirusTotal",
        tone: "unavailable",
        text: "VirusTotal returned zero vendor verdicts (reputation unknown — not treated as clean).",
      };
    }
    const tone = mal >= 3 ? "malicious" : mal > 0 || sus > 0 ? "suspicious" : "clean";
    return {
      source: "VirusTotal",
      tone,
      text:
        mal > 0 || sus > 0
          ? `${mal} of ${total} security vendors flagged malicious and ${sus} flagged suspicious (${harm + undet} reported clean/undetected).`
          : `All ${total} checked security vendors reported no malicious or suspicious activity.`,
    };
  }

  if (src.source === "AbuseIPDB") {
    const conf = typeof raw.abuse_confidence_score === "number" ? raw.abuse_confidence_score : 0;
    const reports = typeof raw.total_reports === "number" ? raw.total_reports : 0;
    const cats = Array.isArray(raw.report_categories) ? (raw.report_categories as string[]) : [];
    const tone = conf >= 50 ? "malicious" : conf >= 20 || conf > 0 ? "suspicious" : "clean";
    const catNote = cats.length > 0 ? ` Common categories: ${cats.slice(0, 3).join(", ")}.` : "";
    const zeroConfNote =
      conf === 0 && reports > 0
        ? ` Note: 0% current confidence does not mean zero historical activity (${reports} report${reports === 1 ? "" : "s"} recorded).`
        : "";
    return {
      source: "AbuseIPDB",
      tone,
      text: `Reported ${conf}% abuse confidence across ${reports} community abuse report${reports === 1 ? "" : "s"}.${catNote}${zeroConfNote}`,
    };
  }

  if (src.source === "IPClassification") {
    return {
      source: "IPClassification",
      tone: "unavailable",
      text: String(
        raw.note ??
          `${String(raw.range_label ?? "Special-use non-routable IP")} — cannot be classified as CLEAN.`
      ),
    };
  }

  if (src.source === "URLPatterns") {
    const indicators = Array.isArray(raw.indicators) ? (raw.indicators as string[]) : [];
    return {
      source: "URLPatterns",
      tone: "suspicious",
      text:
        indicators.length > 0
          ? `Suspicious URL structure detected: ${indicators.join("; ")}.`
          : "Suspicious lexical URL patterns detected.",
    };
  }

  if (src.source === "DNS") {
    const ok = ["ANALYZED", "NO_MATCH", "NOT_LISTED"].includes(src.status);
    if (!ok) {
      return {
        source: "DNS",
        tone: "unavailable",
        text: src.error ?? String(raw.error ?? "DNS resolution failed — host unreachable or does not exist."),
      };
    }
    const domain = typeof raw.domain === "string" ? raw.domain : "this domain";
    const spfRec = Boolean(raw.has_spf_record);
    const dmarcRec = Boolean(raw.has_dmarc_record);
    return {
      source: "DNS",
      tone: "clean",
      text: `Domain ${domain} resolved via DNS (SPF DNS policy: ${spfRec ? "present" : "missing"}, DMARC DNS policy: ${dmarcRec ? "present" : "missing"}). Note: DNS records alone do not verify message authentication.`,
    };
  }

  if (src.source === "Google Safe Browsing") {
    if (src.finding === "malicious") {
      const threats = Array.isArray(raw.threat_types) ? (raw.threat_types as string[]).join(", ") : "unsafe content";
      return {
        source: "Google Safe Browsing",
        tone: "malicious",
        text: `Matched Google Safe Browsing threat list (${threats}).`,
      };
    }
    return {
      source: "Google Safe Browsing",
      tone: "clean",
      text: "No malware, phishing, or unwanted software match found.",
    };
  }

  if (src.source === "URLhaus") {
    if (src.finding === "malicious") {
      return {
        source: "URLhaus",
        tone: "malicious",
        text: `Exact URL matched active malware distribution (${String(raw.threat ?? "malware")}).`,
      };
    }
    if (src.finding === "suspicious") {
      return {
        source: "URLhaus",
        tone: "suspicious",
        text: `Domain/host has previously hosted malware URLs (${String(raw.urls_reported ?? "multiple")} reported), though this exact path was not listed.`,
      };
    }
    return {
      source: "URLhaus",
      tone: "clean",
      text: "Not listed in the abuse.ch URLhaus malware database.",
    };
  }

  if (src.source === "ContentAnalysis") {
    const urg = typeof raw.urgency_count === "number" ? raw.urgency_count : 0;
    const cred = Boolean(raw.credential_request);
    const otp = Boolean(raw.otp_request);
    const pay = Boolean(raw.suspicious_payment);
    const threat = Boolean(raw.account_threat);
    const se = Boolean(raw.social_engineering);
    const instr = Boolean(raw.suspicious_instruction);
    const att = Array.isArray(raw.attachment_references) ? (raw.attachment_references as string[]) : [];
    const brands = Array.isArray(raw.impersonation_brands) ? (raw.impersonation_brands as string[]) : [];

    const detected: string[] = [];
    if (urg > 0) detected.push(`urgency (${urg})`);
    if (cred) detected.push("credential request");
    if (otp) detected.push("OTP/verification code request");
    if (pay) detected.push("financial/payment lure");
    if (threat) detected.push("account suspension threat");
    if (se) detected.push("social engineering lure");
    if (instr) detected.push("suspicious instructions");
    if (att.length > 0) detected.push(`attachment references (${att.join(", ")})`);

    if (detected.length > 0) {
      return {
        source: "ContentAnalysis",
        tone: "suspicious",
        text: `Detected suspicious subject/body indicator(s): ${detected.join(", ")}.${brands.length > 0 ? ` Brand mentions: ${brands.slice(0, 3).join(", ")}.` : ""}`,
      };
    }
    return {
      source: "ContentAnalysis",
      tone: "clean",
      text: `Subject and body analyzed — no urgency, credential, OTP, financial scam, or social engineering indicators found.${brands.length > 0 ? ` Brand mentions noted: ${brands.slice(0, 3).join(", ")}.` : ""}`,
    };
  }

  if (src.source === "EmailHeaders") {
    const spf = typeof raw.spf === "string" ? raw.spf : "UNKNOWN";
    const dkim = typeof raw.dkim === "string" ? raw.dkim : "UNKNOWN";
    const dmarc = typeof raw.dmarc === "string" ? raw.dmarc : "UNKNOWN";
    const mismatch = Boolean(raw.reply_to_mismatch);
    const issues: string[] = [];
    if (spf === "FAIL" || spf === "SOFTFAIL") issues.push(`SPF ${spf}`);
    if (dkim === "FAIL") issues.push("DKIM FAIL");
    if (dmarc === "FAIL") issues.push("DMARC FAIL");
    if (mismatch) issues.push("Reply-To domain mismatch");

    if (issues.length > 0) {
      return {
        source: "EmailHeaders",
        tone: "suspicious",
        text: `Header authentication issues detected: ${issues.join(", ")} (SPF: ${spf}, DKIM: ${dkim}, DMARC: ${dmarc}).`,
      };
    }
    return {
      source: "EmailHeaders",
      tone: "clean",
      text: `Authentication statuses — SPF: ${spf}, DKIM: ${dkim}, DMARC: ${dmarc}. Note: header checks alone do not verify content safety.`,
    };
  }

  return {
    source: src.source,
    tone: src.finding === "malicious" ? "malicious" : src.finding === "suspicious" ? "suspicious" : "clean",
    text: `Check completed with finding: ${src.finding ?? "informational"}.`,
  };
}

export function WhyThisResult({
  evidence,
  score,
  sources,
  analysisNote,
}: WhyThisResultProps) {
  const malicious = evidence.filter((e) => e.evidence_type === "malicious");
  const suspicious = evidence.filter((e) => e.evidence_type === "suspicious");
  const benign = evidence.filter((e) => e.evidence_type === "benign");

  const summary = buildSummary(evidence, score, sources);
  const sourceBreakdowns = sources.map(summarizeSource);

  // Transparent weighted points breakdown (from score.breakdown or computed from stored evidence)
  const malPts = score.breakdown?.malicious_points ?? malicious.reduce((s, e) => s + e.weight, 0);
  const susPts = score.breakdown?.suspicious_points ?? suspicious.reduce((s, e) => s + e.weight, 0);
  const benPts = score.breakdown?.benign_points ?? benign.reduce((s, e) => s + e.weight, 0);
  const totalPts = malPts + susPts + benPts;

  const toneStyles: Record<SourceFindingSummary["tone"], { border: string; badge: string; label: string }> = {
    malicious: { border: "rgba(239, 68, 68, 0.25)", badge: "text-red-400 bg-red-500/10 border-red-500/30", label: "Malicious Signal" },
    suspicious: { border: "rgba(245, 158, 11, 0.25)", badge: "text-amber-400 bg-amber-500/10 border-amber-500/30", label: "Suspicious Signal" },
    clean: { border: "rgba(16, 185, 129, 0.2)", badge: "text-emerald-400 bg-emerald-500/10 border-emerald-500/30", label: "Clean" },
    unavailable: { border: "rgba(100, 116, 139, 0.25)", badge: "text-slate-400 bg-slate-500/10 border-slate-500/30", label: "Unknown / Unavailable" },
  };

  if (evidence.length === 0) {
    return (
      <div
        className="rounded-2xl p-6"
        style={{
          backgroundColor: "rgba(15, 23, 42, 0.8)",
          border: "1px solid rgba(6, 182, 212, 0.12)",
        }}
      >
        <h2 className="text-lg font-semibold text-slate-200 mb-3">
          Why did we give this result?
        </h2>
        <p className="text-slate-300 text-sm leading-relaxed">{summary}</p>
        {sourceBreakdowns.length > 0 && (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3 mt-4">
            {sourceBreakdowns.map((item, idx) => (
              <div
                key={`${item.source}-${idx}`}
                className="rounded-xl p-3.5"
                style={{ backgroundColor: "rgba(2, 8, 23, 0.6)", border: `1px solid ${toneStyles[item.tone].border}` }}
              >
                <div className="flex items-center justify-between gap-2 mb-1.5">
                  <span className="text-xs font-semibold text-slate-200">{item.source}</span>
                  <span className={`px-2 py-0.5 rounded text-[11px] border ${toneStyles[item.tone].badge}`}>
                    {toneStyles[item.tone].label}
                  </span>
                </div>
                <p className="text-xs text-slate-400 leading-relaxed">{item.text}</p>
              </div>
            ))}
          </div>
        )}
        {analysisNote && (
          <p className="text-slate-500 text-xs mt-3">{analysisNote}</p>
        )}
      </div>
    );
  }

  return (
    <div
      className="rounded-2xl p-6"
      style={{
        backgroundColor: "rgba(15, 23, 42, 0.8)",
        border: "1px solid rgba(6, 182, 212, 0.12)",
      }}
    >
      <h2 className="text-lg font-semibold text-slate-200 mb-3">
        Why did we give this result?
      </h2>

      {/* Plain-language summary */}
      <p className="text-sm text-slate-300 leading-relaxed mb-4">{summary}</p>

      {totalPts > 0 && (
        <div
          className="rounded-xl px-4 py-2.5 mb-5 text-xs text-slate-400 flex flex-wrap items-center gap-x-4 gap-y-1"
          style={{ backgroundColor: "rgba(2, 8, 23, 0.55)", border: "1px solid rgba(6, 182, 212, 0.1)" }}
        >
          <span className="font-semibold text-slate-300">Score Calculation:</span>
          <span>Malicious weight: <strong className="text-red-400">{malPts}</strong></span>
          <span>Suspicious weight: <strong className="text-amber-400">{susPts}</strong></span>
          <span>Clean weight: <strong className="text-emerald-400">{benPts}</strong></span>
          <span className="text-slate-500">(Total {totalPts} pts → {score.malicious}% Malicious, {score.suspicious}% Suspicious, {score.safe}% Clean)</span>
        </div>
      )}

      {/* Per-source explanation (VirusTotal, AbuseIPDB, etc. separated clearly) */}
      {sourceBreakdowns.length > 0 && (
        <div className="mb-5">
          <p className="text-xs font-semibold text-slate-400 uppercase tracking-wider mb-3">
            Supporting Findings by Source
          </p>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {sourceBreakdowns.map((item, idx) => (
              <div
                key={`${item.source}-${idx}`}
                className="rounded-xl p-3.5"
                style={{ backgroundColor: "rgba(2, 8, 23, 0.6)", border: `1px solid ${toneStyles[item.tone].border}` }}
              >
                <div className="flex items-center justify-between gap-2 mb-1.5">
                  <span className="text-xs font-semibold text-slate-200">{item.source}</span>
                  <span className={`px-2 py-0.5 rounded text-[11px] border ${toneStyles[item.tone].badge}`}>
                    {toneStyles[item.tone].label}
                  </span>
                </div>
                <p className="text-xs text-slate-300 leading-relaxed">{item.text}</p>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Divider */}
      <div
        className="mb-5"
        style={{ height: "1px", backgroundColor: "rgba(6, 182, 212, 0.1)" }}
      />

      {/* Evidence groups */}
      <div className="space-y-5">
        {malicious.length > 0 && (
          <EvidenceGroup
            label="Malicious Evidence"
            items={malicious}
            bgColor="rgba(239, 68, 68, 0.06)"
            borderColor="rgba(239, 68, 68, 0.2)"
            labelColor="#ef4444"
          />
        )}
        {suspicious.length > 0 && (
          <EvidenceGroup
            label="Suspicious Indicators"
            items={suspicious}
            bgColor="rgba(245, 158, 11, 0.06)"
            borderColor="rgba(245, 158, 11, 0.2)"
            labelColor="#f59e0b"
          />
        )}
        {benign.length > 0 && (
          <EvidenceGroup
            label="Benign Evidence"
            items={benign}
            bgColor="rgba(16, 185, 129, 0.06)"
            borderColor="rgba(16, 185, 129, 0.2)"
            labelColor="#10b981"
          />
        )}
      </div>
    </div>
  );
}

function EvidenceGroup({
  label,
  items,
  bgColor,
  borderColor,
  labelColor,
}: {
  label: string;
  items: EvidenceItem[];
  bgColor: string;
  borderColor: string;
  labelColor: string;
}) {
  return (
    <div
      className="rounded-xl p-4"
      style={{ backgroundColor: bgColor, border: `1px solid ${borderColor}` }}
    >
      <p
        className="text-xs font-semibold mb-3 uppercase tracking-wider"
        style={{ color: labelColor }}
      >
        {label}
      </p>
      <ul className="space-y-2">
        {items.map((item, i) => (
          <li key={i} className="flex items-start gap-2">
            <span className="text-sm mt-0.5 flex-shrink-0" aria-hidden="true">
              {getEvidenceIcon(item.evidence_type)}
            </span>
            <div className="flex-1 min-w-0">
              <span className="text-sm text-slate-200">{item.description}</span>
              <div className="flex items-center gap-2 mt-0.5">
                <span className="text-xs text-slate-500">
                  Source: {item.source}
                </span>
                {item.weight > 0 && (
                  <span className="text-[11px] font-mono text-slate-400">
                    (+{item.weight} pts)
                  </span>
                )}
                {item.timestamp && (
                  <span className="text-xs text-slate-600">
                    {formatTimeOnly(item.timestamp)}
                  </span>
                )}
              </div>
            </div>
          </li>
        ))}
      </ul>
    </div>
  );
}
