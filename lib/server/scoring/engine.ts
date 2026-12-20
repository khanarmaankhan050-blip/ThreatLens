import * as weights from "./weights";
import type { IntegrationResult } from "../integrations/base";

export type EvidenceType = "malicious" | "suspicious" | "benign" | "informational";

export interface EvidenceItem {
  evidence_type: EvidenceType;
  source: string;
  description: string;
  weight: number;
  timestamp: string;
}

export type RiskLevel = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL" | "UNKNOWN";
export type AnalysisQuality = "HIGH" | "MEDIUM" | "LIMITED";

export interface QualityContext {
  totalQueried?: number;
  failedSources?: number;
  unknownSources?: number;
  nonRoutable?: boolean;
  externalTiSuccess?: number;
}

export interface ScoreBreakdown {
  malicious_points: number;
  suspicious_points: number;
  benign_points: number;
  total_points: number;
  deduplicated_count: number;
}

export interface ScoreResult {
  safe: number;
  suspicious: number;
  malicious: number;
  risk_level: RiskLevel;
  analysis_quality: AnalysisQuality;
  insufficient_evidence: boolean;
  successful_sources: number;
  breakdown?: ScoreBreakdown;
}

export function determineRiskLevel(
  maliciousPct: number,
  suspiciousPct: number,
  hasConfirmedMalicious = maliciousPct > 0
): RiskLevel {
  const combinedScore = maliciousPct + suspiciousPct * 0.5;
  if (!hasConfirmedMalicious) {
    // Suspicious indicators alone (without confirmed malicious evidence)
    // must NEVER be classified as MALICIOUS (HIGH/CRITICAL).
    if (combinedScore >= weights.RISK_MEDIUM_THRESHOLD) return "MEDIUM";
    return "LOW";
  }
  if (combinedScore >= weights.RISK_CRITICAL_THRESHOLD) return "CRITICAL";
  if (combinedScore >= weights.RISK_HIGH_THRESHOLD) return "HIGH";
  if (combinedScore >= weights.RISK_MEDIUM_THRESHOLD) return "MEDIUM";
  return "LOW";
}

export function determineQuality(
  successfulSources: number,
  context?: QualityContext
): AnalysisQuality {
  if (context?.nonRoutable || successfulSources < weights.QUALITY_MEDIUM_MIN_SOURCES) {
    return "LIMITED";
  }

  if (typeof context?.externalTiSuccess === "number" && context.externalTiSuccess === 0) {
    return "LIMITED";
  }

  const failed = context?.failedSources ?? 0;
  const unknown = context?.unknownSources ?? 0;

  // High error rate or mostly unknown/unverified sources lowers confidence
  if (failed > successfulSources || unknown >= successfulSources) {
    return successfulSources >= 1 ? "MEDIUM" : "LIMITED";
  }

  const hasEnoughExternalTi =
    typeof context?.externalTiSuccess !== "number" || context.externalTiSuccess >= 2;

  if (successfulSources >= weights.QUALITY_HIGH_MIN_SOURCES && failed <= 1 && hasEnoughExternalTi) {
    return "HIGH";
  }
  if (successfulSources >= weights.QUALITY_MEDIUM_MIN_SOURCES) {
    return "MEDIUM";
  }
  return "LIMITED";
}

export function deduplicateEvidence(evidence: EvidenceItem[]): {
  items: EvidenceItem[];
  removed: number;
} {
  const seen = new Set<string>();
  const items: EvidenceItem[] = [];
  let removed = 0;

  for (const item of evidence) {
    const key = `${item.source.toLowerCase()}::${item.evidence_type}::${item.description.trim().toLowerCase()}`;
    if (seen.has(key)) {
      removed++;
      continue;
    }
    seen.add(key);
    items.push(item);
  }
  return { items, removed };
}

export function calculateScore(
  evidence: EvidenceItem[],
  successfulSources: number,
  qualityContext?: QualityContext
): ScoreResult {
  const { items: uniqueEvidence, removed } = deduplicateEvidence(evidence);

  let maliciousPoints = 0;
  let suspiciousPoints = 0;
  let safePoints = 0;

  for (const item of uniqueEvidence) {
    switch (item.evidence_type) {
      case "malicious":
        maliciousPoints += item.weight;
        break;
      case "suspicious":
        suspiciousPoints += item.weight;
        break;
      case "benign":
        safePoints += item.weight;
        break;
      // informational items don't affect score
    }
  }

  const total = maliciousPoints + suspiciousPoints + safePoints;
  const quality = determineQuality(successfulSources, qualityContext);

  if (total === 0) {
    return {
      safe: 0,
      suspicious: 0,
      malicious: 0,
      risk_level: "UNKNOWN",
      analysis_quality: quality,
      insufficient_evidence: true,
      successful_sources: successfulSources,
      breakdown: {
        malicious_points: 0,
        suspicious_points: 0,
        benign_points: 0,
        total_points: 0,
        deduplicated_count: removed,
      },
    };
  }

  const safePct = Math.round((safePoints / total) * 100);
  const suspiciousPct = Math.round((suspiciousPoints / total) * 100);
  const maliciousPct = Math.max(0, 100 - safePct - suspiciousPct); // ensure sum = 100

  return {
    safe: safePct,
    suspicious: suspiciousPct,
    malicious: maliciousPct,
    risk_level: determineRiskLevel(maliciousPct, suspiciousPct, maliciousPoints > 0),
    analysis_quality: quality,
    insufficient_evidence: false,
    successful_sources: successfulSources,
    breakdown: {
      malicious_points: maliciousPoints,
      suspicious_points: suspiciousPoints,
      benign_points: safePoints,
      total_points: total,
      deduplicated_count: removed,
    },
  };
}

export interface EvidenceOptions {
  /** When true (e.g. unreachable/DNS-failed URL), missing matches do NOT award benign points. */
  suppressBenign?: boolean;
}

/**
 * Convert an IntegrationResult into proportional weighted EvidenceItems.
 * Distinguishes unknown/not-found reputation from confirmed clean evidence.
 */
export function integrationToEvidence(
  result: IntegrationResult,
  options: EvidenceOptions = {}
): EvidenceItem[] {
  const now = new Date().toISOString();
  if (result.status !== "ANALYZED" && result.status !== "NO_MATCH" && result.status !== "NOT_LISTED") {
    return [];
  }

  const suppressBenign = Boolean(options.suppressBenign);
  const items: EvidenceItem[] = [];

  if (result.source === "VirusTotal" && result.raw_summary) {
    const mal = (result.raw_summary.malicious as number) ?? 0;
    const sus = (result.raw_summary.suspicious as number) ?? 0;
    const harm = (result.raw_summary.harmless as number) ?? 0;
    const undet = (result.raw_summary.undetected as number) ?? 0;
    const total = (result.raw_summary.total_engines as number) || mal + sus + harm + undet;

    if (result.finding === "not_found" || total === 0) {
      items.push({
        evidence_type: "informational",
        source: result.source,
        description: "No scan record in VirusTotal database (reputation unknown — not treated as clean)",
        weight: 0,
        timestamp: now,
      });
      return items;
    }

    const cleanCount = harm + undet;
    const flagged = Array.isArray(result.raw_summary.flagged_vendors)
      ? (result.raw_summary.flagged_vendors as Array<{ engine: string; category: string }>)
      : [];
    const malVendors = flagged
      .filter((v) => v.category === "malicious")
      .slice(0, 4)
      .map((v) => v.engine);
    const vendorSuffix = malVendors.length > 0 ? ` (${malVendors.join(", ")})` : "";
    const ratioLabel = `${mal} of ${total}`;

    if (mal >= weights.VIRUSTOTAL_MALICIOUS_THRESHOLD) {
      const scaledMalWeight = Math.min(45, 24 + mal * 2);
      items.push({
        evidence_type: "malicious",
        source: result.source,
        description: `${ratioLabel} security engines reported malicious${vendorSuffix}`,
        weight: scaledMalWeight,
        timestamp: now,
      });
    } else if (mal > 0) {
      items.push({
        evidence_type: "suspicious",
        source: result.source,
        description: `${ratioLabel} security engines flagged malicious${vendorSuffix}`,
        weight: mal * 9,
        timestamp: now,
      });
    }

    if (sus > 0) {
      items.push({
        evidence_type: "suspicious",
        source: result.source,
        description: `${sus} of ${total} security engines reported suspicious`,
        weight: Math.min(20, 6 + sus * 3),
        timestamp: now,
      });
    }

    if (mal === 0 && sus === 0 && result.finding === "clean") {
      if (!suppressBenign) {
        items.push({
          evidence_type: "benign",
          source: result.source,
          description: `0 of ${total} security engines detected threats in VirusTotal`,
          weight: weights.VIRUSTOTAL_CLEAN_WEIGHT,
          timestamp: now,
        });
      }
    } else if (cleanCount > 0 && !suppressBenign) {
      const cleanShare = cleanCount / total;
      const malShare = mal / total;
      const cleanWeight = Math.round(cleanShare * 15 * Math.max(0, 1 - malShare * 4));
      if (cleanWeight > 0) {
        items.push({
          evidence_type: "benign",
          source: result.source,
          description: `${cleanCount} of ${total} security engines reported clean/undetected`,
          weight: cleanWeight,
          timestamp: now,
        });
      }
    }
  }

  if (result.source === "Google Safe Browsing") {
    if (result.finding === "malicious") {
      items.push({
        evidence_type: "malicious",
        source: result.source,
        description: "URL flagged by Google Safe Browsing",
        weight: weights.GSB_MATCH_WEIGHT,
        timestamp: now,
      });
    } else if (result.status === "NO_MATCH" && !suppressBenign) {
      items.push({
        evidence_type: "benign",
        source: result.source,
        description: "No unsafe match returned by Google Safe Browsing",
        weight: weights.GSB_NO_MATCH_WEIGHT,
        timestamp: now,
      });
    }
  }

  if (result.source === "URLhaus") {
    if (result.finding === "malicious") {
      items.push({
        evidence_type: "malicious",
        source: result.source,
        description: `URL identified by URLhaus: ${result.raw_summary?.threat ?? "malware"}`,
        weight: weights.URLHAUS_MALWARE_WEIGHT,
        timestamp: now,
      });
    } else if (result.finding === "suspicious") {
      const host = (result.raw_summary?.host as string) ?? "host";
      const count = (result.raw_summary?.urls_reported as number) ?? 0;
      items.push({
        evidence_type: "suspicious",
        source: result.source,
        description: `Host ${host} has ${count || "reported"} malware URL(s) in URLhaus (${result.raw_summary?.threat ?? "suspicious"})`,
        weight: 20,
        timestamp: now,
      });
    } else if (result.status === "NOT_LISTED" && !suppressBenign) {
      items.push({
        evidence_type: "benign",
        source: result.source,
        description: "URL not found in URLhaus malware database",
        weight: weights.URLHAUS_NOT_LISTED_WEIGHT,
        timestamp: now,
      });
    }
  }

  if (result.source === "AbuseIPDB" && result.confidence !== null) {
    const conf = result.confidence;
    const reports = (result.raw_summary?.total_reports as number) ?? 0;
    const reportNote = ` (${reports} report${reports === 1 ? "" : "s"})`;

    if (conf >= weights.ABUSEIPDB_HIGH_CONFIDENCE_THRESHOLD) {
      items.push({
        evidence_type: "malicious",
        source: result.source,
        description: `AbuseIPDB confidence score: ${conf}%${reportNote}`,
        weight: Math.max(15, Math.round((conf / 100) * weights.ABUSEIPDB_HIGH_WEIGHT)),
        timestamp: now,
      });
      if (conf < 85 && !suppressBenign) {
        const cleanWeight = Math.round(((100 - conf) / 100) * 10);
        if (cleanWeight > 0) {
          items.push({
            evidence_type: "benign",
            source: result.source,
            description: `Remaining ${100 - conf}% below peak abuse confidence`,
            weight: cleanWeight,
            timestamp: now,
          });
        }
      }
    } else if (conf >= weights.ABUSEIPDB_MEDIUM_THRESHOLD) {
      items.push({
        evidence_type: "suspicious",
        source: result.source,
        description: `AbuseIPDB confidence score: ${conf}% (medium)${reportNote}`,
        weight: Math.max(6, Math.round((conf / 100) * 25)),
        timestamp: now,
      });
      if (!suppressBenign) {
        items.push({
          evidence_type: "benign",
          source: result.source,
          description: `Moderate abuse confidence (${100 - conf}% non-abusive margin)`,
          weight: Math.max(4, Math.round(((100 - conf) / 100) * 12)),
          timestamp: now,
        });
      }
    } else if (conf > 0) {
      items.push({
        evidence_type: "suspicious",
        source: result.source,
        description: `AbuseIPDB confidence score: ${conf}% (low)${reportNote}`,
        weight: Math.max(1, Math.round((conf / 100) * 15)),
        timestamp: now,
      });
      if (!suppressBenign) {
        items.push({
          evidence_type: "benign",
          source: result.source,
          description: `Low AbuseIPDB risk (${conf}% confidence${reportNote})`,
          weight: Math.max(5, Math.round(((100 - conf) / 100) * 15)),
          timestamp: now,
        });
      }
    } else {
      // 0% abuse confidence: explicitly distinguish 0 reports from historical reports > 0
      if (reports > 0) {
        items.push({
          evidence_type: "informational",
          source: result.source,
          description: `AbuseIPDB confidence is 0%, though ${reports} historical report${reports === 1 ? "" : "s"} exist`,
          weight: 0,
          timestamp: now,
        });
      }
      if (!suppressBenign) {
        items.push({
          evidence_type: "benign",
          source: result.source,
          description: reports > 0
            ? `AbuseIPDB confidence score: 0% (${reports} historical report${reports === 1 ? "" : "s"})`
            : "AbuseIPDB confidence score: 0% (0 abuse reports)",
          weight: reports > 0 ? 10 : 15,
          timestamp: now,
        });
      }
    }
  }

  return items;
}
