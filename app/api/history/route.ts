import { NextRequest, NextResponse } from "next/server";
import { getHistory, getHistoryCount, initDb } from "@/lib/server/db";
import { neon } from "@neondatabase/serverless";

export const runtime = "nodejs";

export async function GET(req: NextRequest) {
  const { searchParams } = new URL(req.url);
  const page = Math.max(1, parseInt(searchParams.get("page") ?? "1", 10) || 1);
  const limit = Math.min(50, Math.max(1, parseInt(searchParams.get("limit") ?? "20", 10) || 20));

  try {
    await initDb();
    const [items, total] = await Promise.all([
      getHistory(page, limit),
      getHistoryCount(),
    ]);
    const has_more = page * limit < total;
    return NextResponse.json({ page, limit, total, has_more, items });
  } catch (err) {
    console.error("[history/get]", err);
    return NextResponse.json({ error: "Failed to retrieve history", code: "INTERNAL_ERROR" }, { status: 500 });
  }
}

export async function DELETE() {
  if (!process.env.DATABASE_URL) {
    return NextResponse.json({ error: "Database not configured" }, { status: 503 });
  }
  try {
    const sql = neon(process.env.DATABASE_URL);
    await sql`DELETE FROM source_results WHERE analysis_id IN (SELECT id FROM analyses)`;
    await sql`DELETE FROM evidence_items WHERE analysis_id IN (SELECT id FROM analyses)`;
    await sql`DELETE FROM analyses`;
    return NextResponse.json({ success: true, message: "All history cleared" });
  } catch (err) {
    console.error("[history/delete-all]", err);
    return NextResponse.json({ error: "Failed to clear history" }, { status: 500 });
  }
}
