// Base types for all threat intelligence integrations
// Every integration must return this structure — never invent data

export type SourceStatus =
  | "ANALYZED"
  | "NOT_CONFIGURED"
  | "TIMEOUT"
  | "RATE_LIMITED"
  | "INVALID_KEY"
  | "API_ERROR"
  | "ERROR"
  | "NO_MATCH"
  | "NOT_LISTED";

export interface IntegrationResult {
  source: string;
  status: SourceStatus;
  checked_at: string;
  indicator: string;
  indicator_type: string;
  finding: "clean" | "malicious" | "suspicious" | "not_listed" | "not_found" | null;
  severity: "none" | "low" | "medium" | "high" | "critical" | null;
  raw_summary: Record<string, unknown> | null;
  technical_details: Record<string, unknown> | null;
  confidence: number | null;
  error: string | null;
}

export function notConfigured(source: string, indicator: string, type: string): IntegrationResult {
  return {
    source,
    status: "NOT_CONFIGURED",
    checked_at: new Date().toISOString(),
    indicator,
    indicator_type: type,
    finding: null,
    severity: null,
    raw_summary: null,
    technical_details: null,
    confidence: null,
    error: `API key not configured`,
  };
}

export function timeoutResult(source: string, indicator: string, type: string): IntegrationResult {
  return {
    source,
    status: "TIMEOUT",
    checked_at: new Date().toISOString(),
    indicator,
    indicator_type: type,
    finding: null,
    severity: null,
    raw_summary: null,
    technical_details: null,
    confidence: null,
    error: "Request timed out",
  };
}

export function errorResult(
  source: string,
  indicator: string,
  type: string,
  status: SourceStatus,
  error: string
): IntegrationResult {
  return {
    source,
    status,
    checked_at: new Date().toISOString(),
    indicator,
    indicator_type: type,
    finding: null,
    severity: null,
    raw_summary: null,
    technical_details: null,
    confidence: null,
    error,
  };
}

export async function fetchWithTimeout(
  url: string,
  options: RequestInit,
  timeoutMs = 10000
): Promise<Response> {
  const controller = new AbortController();
  const id = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { ...options, signal: controller.signal });
    return res;
  } finally {
    clearTimeout(id);
  }
}

export function handleHttpStatus(
  status: number,
  source: string,
  indicator: string,
  type: string
): IntegrationResult | null {
  if (status === 429) return errorResult(source, indicator, type, "RATE_LIMITED", "Rate limit exceeded");
  if (status === 401 || status === 403) return errorResult(source, indicator, type, "INVALID_KEY", "Invalid API key");
  if (status >= 500) return errorResult(source, indicator, type, "API_ERROR", `Server error: HTTP ${status}`);
  return null;
}
