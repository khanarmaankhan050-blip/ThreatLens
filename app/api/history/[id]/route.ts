import { NextRequest, NextResponse } from "next/server";
import { deleteAnalysis, initDb } from "@/lib/server/db";

export const runtime = "nodejs";

export async function DELETE(
  _req: NextRequest,
  context: { params: Promise<{ id: string }> }
) {
  const { id } = await context.params;
  try {
    await initDb();
    const deleted = await deleteAnalysis(id);
    if (!deleted) {
      return NextResponse.json({ error: "Not found", code: "NOT_FOUND" }, { status: 404 });
    }
    return NextResponse.json({ deleted: true, id });
  } catch (err) {
    console.error("[history/delete]", err);
    return NextResponse.json({ error: "Failed to delete", code: "INTERNAL_ERROR" }, { status: 500 });
  }
}
