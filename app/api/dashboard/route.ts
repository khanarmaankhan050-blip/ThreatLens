import { NextResponse } from "next/server";
import { neon } from "@neondatabase/serverless";

export const runtime = "nodejs";

export async function GET() {
  if (!process.env.DATABASE_URL) {
    return NextResponse.json({ error: "Database not configured" }, { status: 503 });
  }

  try {
    const sql = neon(process.env.DATABASE_URL);

    // Total and by-type counts
    const totalsRows = await sql`
      SELECT
        COUNT(*) AS total,
        COUNT(*) FILTER (WHERE indicator_type = 'url') AS url_count,
        COUNT(*) FILTER (WHERE indicator_type = 'ip') AS ip_count,
        COUNT(*) FILTER (WHERE indicator_type = 'email_message') AS email_message_count
      FROM analyses
    `;
    const totals = totalsRows[0] ?? { total: 0, url_count: 0, ip_count: 0, email_message_count: 0 };

    // By-risk counts (mutually exclusive — sum always equals total)
    const riskRows = await sql`
      SELECT
        COUNT(*) FILTER (WHERE risk_level = 'LOW' AND NOT COALESCE(insufficient_evidence, false)) AS safe_count,
        COUNT(*) FILTER (WHERE risk_level = 'MEDIUM' AND NOT COALESCE(insufficient_evidence, false)) AS suspicious_count,
        COUNT(*) FILTER (WHERE risk_level IN ('HIGH', 'CRITICAL') AND NOT COALESCE(insufficient_evidence, false)) AS malicious_count,
        COUNT(*) FILTER (
          WHERE COALESCE(insufficient_evidence, false) = true
             OR risk_level IS NULL
             OR risk_level NOT IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')
        ) AS unknown_count
      FROM analyses
    `;
    const risks = riskRows[0] ?? { safe_count: 0, suspicious_count: 0, malicious_count: 0, unknown_count: 0 };

    // Recent 10 analyses
    const recent = await sql`
      SELECT id, indicator_type, indicator, risk_level, safe_score, suspicious_score, malicious_score, insufficient_evidence, created_at
      FROM analyses
      ORDER BY created_at DESC
      LIMIT 10
    `;

    return NextResponse.json({
      total: Number(totals.total),
      by_type: {
        url: Number(totals.url_count),
        ip: Number(totals.ip_count),
        email_message: Number(totals.email_message_count),
      },
      by_risk: {
        safe: Number(risks.safe_count),
        suspicious: Number(risks.suspicious_count),
        malicious: Number(risks.malicious_count),
        unknown: Number(risks.unknown_count),
      },
      recent,
    });
  } catch (err) {
    console.error("Dashboard query error:", err);
    return NextResponse.json(
      { error: "Failed to load dashboard data" },
      { status: 500 }
    );
  }
}
