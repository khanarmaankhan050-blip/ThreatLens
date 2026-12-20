// Database layer using @neondatabase/serverless
// For Vercel: DATABASE_URL points to Neon PostgreSQL
// For local dev: Use a local PostgreSQL or Neon free tier

import { neon } from "@neondatabase/serverless";
import { v4 as uuidv4 } from "uuid";

function getDb() {
  const url = process.env.DATABASE_URL;
  if (!url) throw new Error("DATABASE_URL environment variable is not set");
  return neon(url);
}

// Initialize database tables (called on first use)
export async function initDb(): Promise<void> {
  const sql = getDb();
  await sql`
    CREATE TABLE IF NOT EXISTS analyses (
      id TEXT PRIMARY KEY,
      indicator TEXT NOT NULL,
      indicator_type TEXT NOT NULL,
      normalized_indicator TEXT,
      created_at TIMESTAMPTZ DEFAULT NOW(),
      safe_score FLOAT DEFAULT 0,
      suspicious_score FLOAT DEFAULT 0,
      malicious_score FLOAT DEFAULT 0,
      risk_level TEXT,
      analysis_quality TEXT,
      insufficient_evidence BOOLEAN DEFAULT FALSE,
      sources_checked INTEGER DEFAULT 0,
      sources_available INTEGER DEFAULT 0,
      technical_details JSONB
    )
  `;
  await sql`
    ALTER TABLE analyses ADD COLUMN IF NOT EXISTS technical_details JSONB
  `;
  await sql`
    CREATE TABLE IF NOT EXISTS source_results (
      id TEXT PRIMARY KEY,
      analysis_id TEXT REFERENCES analyses(id) ON DELETE CASCADE,
      source TEXT NOT NULL,
      status TEXT NOT NULL,
      finding TEXT,
      severity TEXT,
      raw_summary JSONB,
      checked_at TIMESTAMPTZ
    )
  `;
  await sql`
    CREATE TABLE IF NOT EXISTS evidence_items (
      id TEXT PRIMARY KEY,
      analysis_id TEXT REFERENCES analyses(id) ON DELETE CASCADE,
      evidence_type TEXT NOT NULL,
      source TEXT NOT NULL,
      description TEXT NOT NULL,
      weight FLOAT NOT NULL,
      timestamp TIMESTAMPTZ DEFAULT NOW()
    )
  `;
  await sql`
    CREATE INDEX IF NOT EXISTS idx_analyses_created_at ON analyses(created_at DESC)
  `;
}

export interface AnalysisRecord {
  id: string;
  indicator: string;
  indicator_type: string;
  normalized_indicator: string;
  created_at: string;
  safe_score: number;
  suspicious_score: number;
  malicious_score: number;
  risk_level: string | null;
  analysis_quality: string | null;
  insufficient_evidence: boolean;
  sources_checked: number;
  sources_available: number;
  technical_details?: Record<string, unknown> | null;
}

export interface SourceResultRecord {
  id: string;
  analysis_id: string;
  source: string;
  status: string;
  finding: string | null;
  severity: string | null;
  raw_summary: Record<string, unknown> | null;
  checked_at: string | null;
}

export interface EvidenceRecord {
  id: string;
  analysis_id: string;
  evidence_type: string;
  source: string;
  description: string;
  weight: number;
  timestamp: string;
}

export async function saveAnalysis(data: Omit<AnalysisRecord, "id" | "created_at">): Promise<string> {
  const sql = getDb();
  const id = uuidv4();
  await sql`
    INSERT INTO analyses (
      id, indicator, indicator_type, normalized_indicator,
      safe_score, suspicious_score, malicious_score,
      risk_level, analysis_quality, insufficient_evidence,
      sources_checked, sources_available, technical_details
    ) VALUES (
      ${id}, ${data.indicator}, ${data.indicator_type}, ${data.normalized_indicator},
      ${data.safe_score}, ${data.suspicious_score}, ${data.malicious_score},
      ${data.risk_level}, ${data.analysis_quality}, ${data.insufficient_evidence},
      ${data.sources_checked}, ${data.sources_available},
      ${data.technical_details ? JSON.stringify(data.technical_details) : null}
    )
  `;
  return id;
}

export async function saveSourceResult(data: Omit<SourceResultRecord, "id">): Promise<void> {
  const sql = getDb();
  await sql`
    INSERT INTO source_results (id, analysis_id, source, status, finding, severity, raw_summary, checked_at)
    VALUES (
      ${uuidv4()}, ${data.analysis_id}, ${data.source}, ${data.status},
      ${data.finding}, ${data.severity},
      ${JSON.stringify(data.raw_summary)},
      ${data.checked_at}
    )
  `;
}

export async function saveEvidenceItem(data: Omit<EvidenceRecord, "id">): Promise<void> {
  const sql = getDb();
  await sql`
    INSERT INTO evidence_items (id, analysis_id, evidence_type, source, description, weight, timestamp)
    VALUES (
      ${uuidv4()}, ${data.analysis_id}, ${data.evidence_type},
      ${data.source}, ${data.description}, ${data.weight}, ${data.timestamp}
    )
  `;
}

export async function getAnalysis(id: string): Promise<AnalysisRecord | null> {
  const sql = getDb();
  const rows = await sql`SELECT * FROM analyses WHERE id = ${id} LIMIT 1`;
  return (rows[0] as AnalysisRecord) ?? null;
}

export async function getSourceResults(analysisId: string): Promise<SourceResultRecord[]> {
  const sql = getDb();
  const rows = await sql`SELECT * FROM source_results WHERE analysis_id = ${analysisId}`;
  return rows as SourceResultRecord[];
}

export async function getEvidenceItems(analysisId: string): Promise<EvidenceRecord[]> {
  const sql = getDb();
  const rows = await sql`SELECT * FROM evidence_items WHERE analysis_id = ${analysisId} ORDER BY timestamp ASC`;
  return rows as EvidenceRecord[];
}

export async function getHistory(page: number, limit: number): Promise<AnalysisRecord[]> {
  const sql = getDb();
  const offset = (page - 1) * limit;
  const rows = await sql`
    SELECT * FROM analyses ORDER BY created_at DESC LIMIT ${limit} OFFSET ${offset}
  `;
  return rows as AnalysisRecord[];
}

export async function getHistoryCount(): Promise<number> {
  const sql = getDb();
  const rows = await sql`SELECT COUNT(*) AS total FROM analyses`;
  return Number(rows[0]?.total ?? 0);
}

export async function deleteAnalysis(id: string): Promise<boolean> {
  const sql = getDb();
  const rows = await sql`DELETE FROM analyses WHERE id = ${id} RETURNING id`;
  return rows.length > 0;
}
