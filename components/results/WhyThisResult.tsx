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
    parts.push(
      "The analysis collected insufficient evidence to determine a meaningful risk level."
    );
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
  } else if (!geminiSrc) {
    parts.push("Gemini AI was not queried for this analysis type.");
  }

  // 4 — Missing sources caveat
  if (failed.length > 0 || notConfigured.length > 0) {
    parts.push(
      "Sources that did not respond are treated as missing data, not as clean evidence — this may affect analysis completeness."
    );
  }

  return parts.join(" ");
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
        <p className="text-slate-400 text-sm leading-relaxed">{summary}</p>
        {analysisNote && (
          <p className="text-slate-500 text-xs mt-2">{analysisNote}</p>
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
      <p className="text-sm text-slate-300 leading-relaxed mb-5">{summary}</p>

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
