// VirusTotal API v3 integration
// Official docs: https://developers.virustotal.com/reference/overview
// Supports: URL, domain, IP analysis

import {
  IntegrationResult,
  notConfigured,
  timeoutResult,
  errorResult,
  handleHttpStatus,
  fetchWithTimeout,
} from "./base";

const VT_BASE = "https://www.virustotal.com/api/v3";

function b64url(str: string): string {
  return Buffer.from(str).toString("base64url");
}

export async function analyzeWithVirusTotal(
  indicator: string,
  type: "url" | "domain" | "ip",
  apiKey: string | undefined
): Promise<IntegrationResult> {
  if (!apiKey) return notConfigured("VirusTotal", indicator, type);

  const endpoint =
    type === "url"
      ? `${VT_BASE}/urls/${b64url(indicator)}`
      : type === "domain"
      ? `${VT_BASE}/domains/${indicator}`
      : `${VT_BASE}/ip_addresses/${indicator}`;

  const headers = { "x-apikey": apiKey };

  let res: Response;
  try {
    res = await fetchWithTimeout(endpoint, { headers }, 12000);
  } catch (err) {
    if (err instanceof Error && err.name === "AbortError") {
      return timeoutResult("VirusTotal", indicator, type);
    }
    return errorResult("VirusTotal", indicator, type, "ERROR", "Network error");
  }

  if (res.status === 404) {
    // Not yet analyzed or not in database
    return {
      source: "VirusTotal",
      status: "ANALYZED",
      checked_at: new Date().toISOString(),
      indicator,
      indicator_type: type,
      finding: "not_found",
      severity: "none",
      raw_summary: { note: "Not found in VirusTotal database" },
      technical_details: null,
      confidence: null,
      error: null,
    };
  }

  const httpErr = handleHttpStatus(res.status, "VirusTotal", indicator, type);
  if (httpErr) return httpErr;

  if (!res.ok) {
    return errorResult("VirusTotal", indicator, type, "API_ERROR", `HTTP ${res.status}`);
  }

  let data: Record<string, unknown>;
  try {
    data = await res.json() as Record<string, unknown>;
  } catch {
    return errorResult("VirusTotal", indicator, type, "API_ERROR", "Invalid JSON response");
  }

  const attrs = (data?.data as Record<string, unknown>)?.attributes as Record<string, unknown> | undefined;
  if (!attrs) {
    return errorResult("VirusTotal", indicator, type, "API_ERROR", "Unexpected response structure");
  }

  const stats = attrs.last_analysis_stats as Record<string, number> | undefined;
  const malicious = stats?.malicious ?? 0;
  const suspicious = stats?.suspicious ?? 0;
  const harmless = stats?.harmless ?? 0;
  const undetected = stats?.undetected ?? 0;
  const timeout = stats?.timeout ?? 0;

  let finding: IntegrationResult["finding"] = "clean";
  let severity: IntegrationResult["severity"] = "none";

  if (malicious > 0) {
    finding = "malicious";
    severity = malicious >= 10 ? "critical" : malicious >= 5 ? "high" : malicious >= 3 ? "medium" : "low";
  } else if (suspicious > 0) {
    finding = "suspicious";
    severity = "low";
  }

  const reputation = attrs.reputation as number | undefined;
  const categories = attrs.categories as Record<string, string> | undefined;
  const lastAnalysisDate = attrs.last_analysis_date as number | undefined;

  return {
    source: "VirusTotal",
    status: "ANALYZED",
    checked_at: new Date().toISOString(),
    indicator,
    indicator_type: type,
    finding,
    severity,
    raw_summary: {
      malicious,
      suspicious,
      harmless,
      undetected,
      timeout,
      total_engines: malicious + suspicious + harmless + undetected + timeout,
      reputation: reputation ?? null,
    },
    technical_details: {
      categories: categories ?? null,
      last_analysis_date: lastAnalysisDate
        ? new Date(lastAnalysisDate * 1000).toISOString()
        : null,
    },
    confidence: stats ? Math.round((malicious / Math.max(1, malicious + harmless + undetected)) * 100) : null,
    error: null,
  };
}
