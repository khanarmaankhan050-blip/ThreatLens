import * as weights from "./weights";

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

export interface ScoreResult {
  safe: number;
  suspicious: number;
  malicious: number;
  risk_level: RiskLevel;
  analysis_quality: AnalysisQuality;
  insufficient_evidence: boolean;
  successful_sources: number;
}

export function determineRiskLevel(maliciousPct: number, suspiciousPct: number): RiskLevel {
  const combinedScore = maliciousPct + suspiciousPct * 0.5;
  if (combinedScore >= weights.RISK_CRITICAL_THRESHOLD) return "CRITICAL";
  if (combinedScore >= weights.RISK_HIGH_THRESHOLD) return "HIGH";
  if (combinedScore >= weights.RISK_MEDIUM_THRESHOLD) return "MEDIUM";
  return "LOW";
}

export function determineQuality(successfulSources: number): AnalysisQuality {
  if (successfulSources >= weights.QUALITY_HIGH_MIN_SOURCES) return "HIGH";
  if (successfulSources >= weights.QUALITY_MEDIUM_MIN_SOURCES) return "MEDIUM";
  return "LIMITED";
}

export function calculateScore(
  evidence: EvidenceItem[],
  successfulSources: number
): ScoreResult {
  let maliciousPoints = 0;
  let suspiciousPoints = 0;
  let safePoints = 0;

  for (const item of evidence) {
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

  if (total === 0) {
    return {
      safe: 0,
      suspicious: 0,
      malicious: 0,
      risk_level: "UNKNOWN",
      analysis_quality: determineQuality(successfulSources),
      insufficient_evidence: true,
      successful_sources: successfulSources,
    };
  }

  const safePct = Math.round((safePoints / total) * 100);
  const suspiciousPct = Math.round((suspiciousPoints / total) * 100);
  const maliciousPct = 100 - safePct - suspiciousPct; // ensure sum = exactly 100

  return {
    safe: safePct,
    suspicious: suspiciousPct,
    malicious: maliciousPct,
    risk_level: determineRiskLevel(maliciousPct, suspiciousPct),
    analysis_quality: determineQuality(successfulSources),
    insufficient_evidence: false,
    successful_sources: successfulSources,
  };
}
