import { NextRequest, NextResponse } from "next/server";
import { getAnalysis, getSourceResults, getEvidenceItems, initDb } from "@/lib/server/db";

export const runtime = "nodejs";

export async function GET(
  _req: NextRequest,
  context: { params: Promise<{ id: string }> }
) {
  const { id } = await context.params;
  try {
    await initDb();
    const analysis = await getAnalysis(id);
    if (!analysis) {
      return NextResponse.json({ error: "Analysis not found", code: "NOT_FOUND" }, { status: 404 });
    }
    const [sources, evidence] = await Promise.all([
      getSourceResults(id),
      getEvidenceItems(id),
    ]);
    const tech = (analysis.technical_details ?? {}) as Record<string, unknown>;
    return NextResponse.json({
      id: analysis.id,
      indicator: analysis.indicator,
      indicator_type: analysis.indicator_type,
      normalized_indicator: analysis.normalized_indicator,
      created_at: analysis.created_at,
      score: {
        safe: analysis.safe_score,
        suspicious: analysis.suspicious_score,
        malicious: analysis.malicious_score,
        risk_level: analysis.risk_level ?? "UNKNOWN",
        analysis_quality: analysis.analysis_quality ?? "LIMITED",
        insufficient_evidence: analysis.insufficient_evidence,
      },
      sources: sources.map((s) => ({
        source: s.source,
        status: s.status,
        checked_at: s.checked_at,
        finding: s.finding,
        severity: s.severity,
        raw_summary: s.raw_summary,
        error: null,
      })),
      evidence: evidence.map((e) => ({
        evidence_type: e.evidence_type,
        source: e.source,
        description: e.description,
        weight: e.weight,
        timestamp: e.timestamp,
      })),
      sources_checked: analysis.sources_checked,
      sources_available: analysis.sources_available,
      dns: tech.dns ?? null,
      tls: tech.tls ?? null,
      redirect_chain: Array.isArray(tech.redirect_chain) ? tech.redirect_chain : [],
      email_auth: tech.email_auth ?? null,
      extracted_links: Array.isArray(tech.extracted_links) ? tech.extracted_links : [],
      analysis_note: analysis.insufficient_evidence
        ? "Insufficient evidence to calculate a meaningful score."
        : analysis.sources_available < analysis.sources_checked
        ? `Analysis completed with ${analysis.sources_available} of ${analysis.sources_checked} sources available.`
        : null,
    });
  } catch (err) {
    console.error("[analysis/get]", err);
    return NextResponse.json({ error: "Failed to retrieve analysis", code: "INTERNAL_ERROR" }, { status: 500 });
  }
}
