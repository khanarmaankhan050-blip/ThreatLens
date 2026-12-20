import type { AnalysisResult, AnalysisType } from "./types";

export type { AnalysisType };

// API_BASE is empty string for same-origin calls (works on any port/host)
const API_BASE = process.env.NEXT_PUBLIC_API_URL ?? "";

// IMPORTANT: No API keys here. All keys are server-side environment variables only.

async function handleResponse<T>(res: Response): Promise<T> {
  if (!res.ok) {
    let errMsg = `Request failed: ${res.status}`;
    try {
      const body = await res.json();
      if (body.error) errMsg = body.error;
      else if (body.detail?.error) errMsg = body.detail.error;
      else if (typeof body.detail === "string") errMsg = body.detail;
    } catch {
      // ignore parse errors
    }
    throw new Error(errMsg);
  }
  return res.json() as Promise<T>;
}

export async function analyzeIndicator(
  type: AnalysisType,
  indicator: string
): Promise<AnalysisResult> {
  // Convert email_message underscore to hyphen for URL path (route handles both)
  const routeType = type === "email_message" ? "email_message" : type;
  // Email analysis involves multi-step checks (DNS, AbuseIPDB, URL scanning)
  // Use a longer timeout for email vs URL/IP
  const timeoutMs = type === "email_message" ? 90000 : 60000;
  const saveHistory =
    typeof window === "undefined"
      ? true
      : window.localStorage.getItem("threatlens_store_history") !== "false";

  let res: Response;
  try {
    res = await fetch(`${API_BASE}/api/analyze/${routeType}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ indicator, save_history: saveHistory }),
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (err) {
    if (err instanceof Error && (err.name === "TimeoutError" || err.name === "AbortError")) {
      throw new Error("Analysis is taking longer than expected. Please try again — complex emails with many links may take up to 90 seconds.");
    }
    throw err;
  }
  const result = await handleResponse<AnalysisResult>(res);
  if (!saveHistory && typeof window !== "undefined") {
    try {
      window.sessionStorage.setItem(`threatlens_ephemeral_${result.id}`, JSON.stringify(result));
    } catch {
      // ignore storage quota errors
    }
  }
  return result;
}

export async function getAnalysis(id: string): Promise<AnalysisResult> {
  const res = await fetch(`${API_BASE}/api/analysis/${id}`, {
    signal: AbortSignal.timeout(30000),
  });
  return handleResponse<AnalysisResult>(res);
}

export interface HistoryItem {
  id: string;
  indicator: string;
  indicator_type: string;
  created_at: string;
  risk_level: string | null;
  analysis_quality: string | null;
  safe_score: number | null;
  suspicious_score: number | null;
  malicious_score: number | null;
  insufficient_evidence: boolean;
}

export interface HistoryResponse {
  page: number;
  limit: number;
  total?: number;
  has_more?: boolean;
  items: HistoryItem[];
}

export async function getHistory(page = 1, limit = 20): Promise<HistoryResponse> {
  const res = await fetch(`${API_BASE}/api/history?page=${page}&limit=${limit}`, {
    signal: AbortSignal.timeout(15000),
  });
  return handleResponse<HistoryResponse>(res);
}

export async function deleteHistory(id: string): Promise<void> {
  const res = await fetch(`${API_BASE}/api/history/${id}`, {
    method: "DELETE",
    signal: AbortSignal.timeout(15000),
  });
  await handleResponse<{ deleted: boolean }>(res);
}
