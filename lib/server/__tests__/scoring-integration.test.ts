import { describe, it, expect } from "vitest";
import { calculateScore, integrationToEvidence } from "../scoring/engine";
import type { IntegrationResult } from "../integrations/base";

function makeResult(overrides: Partial<IntegrationResult>): IntegrationResult {
  return {
    source: "VirusTotal",
    status: "ANALYZED",
    checked_at: new Date().toISOString(),
    indicator: "188.191.144.246",
    indicator_type: "ip",
    finding: "clean",
    severity: "none",
    raw_summary: {},
    technical_details: null,
    confidence: null,
    error: null,
    ...overrides,
  };
}

describe("Proportional Evidence & Scoring Integration", () => {
  it("produces nuanced percentages for partial VT detections (6/92) + 100% AbuseIPDB instead of 100%/0%", () => {
    const vt = makeResult({
      source: "VirusTotal",
      finding: "malicious",
      severity: "high",
      raw_summary: {
        malicious: 6,
        suspicious: 2,
        harmless: 63,
        undetected: 21,
        total_engines: 92,
        flagged_vendors: [
          { engine: "BitDefender", category: "malicious", result: "phishing" },
          { engine: "GreyNoise", category: "malicious", result: "malicious" },
        ],
      },
    });
    const abuse = makeResult({
      source: "AbuseIPDB",
      finding: "malicious",
      severity: "high",
      confidence: 100,
      raw_summary: { abuse_confidence_score: 100, total_reports: 42 },
    });

    const evidence = [
      ...integrationToEvidence(vt),
      ...integrationToEvidence(abuse),
    ];
    const score = calculateScore(evidence, 2);

    expect(score.risk_level).toBe("CRITICAL");
    expect(score.malicious).toBeGreaterThan(60);
    expect(score.malicious).toBeLessThan(100);
    expect(score.suspicious).toBeGreaterThan(0);
    expect(score.safe).toBeGreaterThan(0);
    expect(score.safe + score.suspicious + score.malicious).toBe(100);
  });

  it("does not silently drop 1-2 VirusTotal malicious detections", () => {
    const vt = makeResult({
      source: "VirusTotal",
      finding: "malicious",
      severity: "low",
      raw_summary: {
        malicious: 1,
        suspicious: 0,
        harmless: 70,
        undetected: 21,
        total_engines: 92,
      },
    });

    const evidence = integrationToEvidence(vt);
    expect(evidence.some((e) => e.evidence_type === "suspicious")).toBe(true);
    const score = calculateScore(evidence, 1);
    expect(score.suspicious).toBeGreaterThan(0);
    expect(score.safe).toBeLessThan(100);
  });

  it("returns 100% SAFE only when all sources report zero threats", () => {
    const vt = makeResult({
      source: "VirusTotal",
      finding: "clean",
      raw_summary: { malicious: 0, suspicious: 0, harmless: 72, undetected: 20, total_engines: 92 },
    });
    const abuse = makeResult({
      source: "AbuseIPDB",
      finding: "clean",
      confidence: 0,
      raw_summary: { abuse_confidence_score: 0, total_reports: 0 },
    });

    const evidence = [
      ...integrationToEvidence(vt),
      ...integrationToEvidence(abuse),
    ];
    const score = calculateScore(evidence, 2);
    expect(score.safe).toBe(100);
    expect(score.malicious).toBe(0);
    expect(score.risk_level).toBe("LOW");
  });

  it("reflects low non-zero AbuseIPDB confidence proportionally", () => {
    const abuse = makeResult({
      source: "AbuseIPDB",
      finding: "clean",
      confidence: 12,
      raw_summary: { abuse_confidence_score: 12, total_reports: 3 },
    });

    const evidence = integrationToEvidence(abuse);
    const score = calculateScore(evidence, 1);
    expect(score.suspicious).toBeGreaterThan(0);
    expect(score.safe).toBeGreaterThan(score.suspicious);
  });

  it("records suspicious evidence for URLhaus host-level matches", () => {
    const uh = makeResult({
      source: "URLhaus",
      indicator: "https://example.org/login",
      indicator_type: "url",
      finding: "suspicious",
      severity: "low",
      raw_summary: {
        match_type: "host",
        host: "example.org",
        threat: "malware_download",
        urls_reported: 4,
      },
    });

    const evidence = integrationToEvidence(uh);
    expect(evidence).toHaveLength(1);
    expect(evidence[0].evidence_type).toBe("suspicious");
  });

  it("handles mixed URL results (GSB clean + URLhaus clean + VT partial detections) consistently", () => {
    const vt = makeResult({
      source: "VirusTotal",
      indicator: "https://suspicious.example/path",
      indicator_type: "url",
      finding: "malicious",
      raw_summary: { malicious: 2, suspicious: 1, harmless: 60, undetected: 25, total_engines: 88 },
    });
    const gsb = makeResult({
      source: "Google Safe Browsing",
      status: "NO_MATCH",
      indicator: "https://suspicious.example/path",
      indicator_type: "url",
      finding: "clean",
    });
    const uh = makeResult({
      source: "URLhaus",
      status: "NOT_LISTED",
      indicator: "https://suspicious.example/path",
      indicator_type: "url",
      finding: "not_listed",
    });

    const evidence = [
      ...integrationToEvidence(vt),
      ...integrationToEvidence(gsb),
      ...integrationToEvidence(uh),
    ];
    const score = calculateScore(evidence, 3);
    expect(score.safe + score.suspicious + score.malicious).toBe(100);
    expect(score.suspicious).toBeGreaterThan(0);
    expect(score.safe).toBeGreaterThan(0);
    expect(score.analysis_quality).toBe("MEDIUM");
  });
});
