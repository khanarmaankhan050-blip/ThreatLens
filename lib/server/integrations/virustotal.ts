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

  const stats = attrs.last_analysis_stats as Record<string, unknown> | undefined;
  if (
    !stats ||
    typeof stats !== "object" ||
    typeof stats.malicious !== "number" ||
    typeof stats.harmless !== "number" ||
    typeof stats.undetected !== "number"
  ) {
    return errorResult(
      "VirusTotal",
      indicator,
      type,
      "API_ERROR",
      "Incomplete or invalid analysis statistics from VirusTotal"
    );
  }

  const malicious = Math.max(0, stats.malicious);
  const suspicious = typeof stats.suspicious === "number" ? Math.max(0, stats.suspicious) : 0;
  const harmless = Math.max(0, stats.harmless);
  const undetected = Math.max(0, stats.undetected);
  const timeout = typeof stats.timeout === "number" ? Math.max(0, stats.timeout) : 0;
  const totalEngines = malicious + suspicious + harmless + undetected + timeout;

  if (totalEngines === 0) {
    return {
      source: "VirusTotal",
      status: "ANALYZED",
      checked_at: new Date().toISOString(),
      indicator,
      indicator_type: type,
      finding: "not_found",
      severity: "none",
      raw_summary: {
        total_engines: 0,
        note: "No engine verdicts available yet in VirusTotal",
      },
      technical_details: null,
      confidence: null,
      error: null,
    };
  }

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
  const asn = attrs.asn as number | undefined;
  const asOwner = attrs.as_owner as string | undefined;
  const country = attrs.country as string | undefined;
  const network = attrs.network as string | undefined;

  // Extract individual flagged vendor detections (malicious first, then suspicious)
  type VtEngineEntry = { category?: string; result?: string | null; engine_name?: string };
  const rawResults = attrs.last_analysis_results as Record<string, VtEngineEntry> | undefined;
  const flaggedVendors: Array<{ engine: string; category: string; result: string }> = [];
  if (rawResults && typeof rawResults === "object") {
    for (const [engineKey, entry] of Object.entries(rawResults)) {
      if (entry?.category === "malicious" || entry?.category === "suspicious") {
        flaggedVendors.push({
          engine: entry.engine_name ?? engineKey,
          category: entry.category,
          result: entry.result ?? entry.category,
        });
      }
    }
    flaggedVendors.sort((a, b) => {
      if (a.category === b.category) return a.engine.localeCompare(b.engine);
      return a.category === "malicious" ? -1 : 1;
    });
  }

  const lastAnalysisIso = lastAnalysisDate
    ? new Date(lastAnalysisDate * 1000).toISOString()
    : null;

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
      total_engines: totalEngines,
      reputation: reputation ?? null,
      asn: asn ?? null,
      as_owner: asOwner ?? null,
      country: country ?? null,
      network: network ?? null,
      last_analysis_date: lastAnalysisIso,
      flagged_vendors: flaggedVendors.slice(0, 20),
    },
    technical_details: {
      categories: categories ?? null,
      last_analysis_date: lastAnalysisIso,
    },
    confidence: Math.round(((malicious + suspicious * 0.5) / totalEngines) * 100),
    error: null,
  };
}
