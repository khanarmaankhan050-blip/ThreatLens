// PhishTank integration
// Official API docs: https://www.phishtank.com/api_info.php

import {
  IntegrationResult,
  notConfigured,
  timeoutResult,
  errorResult,
  handleHttpStatus,
  fetchWithTimeout,
} from "./base";

export async function analyzeWithPhishTank(
  url: string,
  appKey: string | undefined
): Promise<IntegrationResult> {
  // PhishTank works without an API key but is rate-limited heavily
  // If no key, we still attempt (anonymous access)

  const body = new URLSearchParams({ url, format: "json" });
  if (appKey) body.set("app_key", appKey);

  let res: Response;
  try {
    res = await fetchWithTimeout(
      "https://checkurl.phishtank.com/checkurl/",
      {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: body.toString(),
      },
      12000
    );
  } catch (err) {
    if (err instanceof Error && err.name === "AbortError") {
      return timeoutResult("PhishTank", url, "url");
    }
    return errorResult("PhishTank", url, "url", "ERROR", "Network error");
  }

  if (res.status === 509) {
    return errorResult("PhishTank", url, "url", "RATE_LIMITED", "PhishTank rate limit exceeded");
  }

  const httpErr = handleHttpStatus(res.status, "PhishTank", url, "url");
  if (httpErr) return httpErr;

  if (!res.ok) {
    return errorResult("PhishTank", url, "url", "API_ERROR", `HTTP ${res.status}`);
  }

  let data: Record<string, unknown>;
  try {
    data = await res.json() as Record<string, unknown>;
  } catch {
    return errorResult("PhishTank", url, "url", "API_ERROR", "Invalid JSON response");
  }

  const results = data?.results as Record<string, unknown> | undefined;
  if (!results) {
    return errorResult("PhishTank", url, "url", "API_ERROR", "Unexpected response structure");
  }

  const inDatabase = Boolean(results.in_database);

  if (!inDatabase) {
    return {
      source: "PhishTank",
      status: "NOT_LISTED",
      checked_at: new Date().toISOString(),
      indicator: url,
      indicator_type: "url",
      finding: "not_listed",
      severity: "none",
      raw_summary: { in_database: false, note: "URL not found in PhishTank database" },
      technical_details: null,
      confidence: null,
      error: null,
    };
  }

  const valid = Boolean(results.valid);
  const verified = Boolean(results.verified);

  return {
    source: "PhishTank",
    status: "ANALYZED",
    checked_at: new Date().toISOString(),
    indicator: url,
    indicator_type: "url",
    finding: valid ? "malicious" : "suspicious",
    severity: verified ? "high" : "medium",
    raw_summary: {
      in_database: inDatabase,
      valid,
      verified,
      phish_detail_url: results.phish_detail_url ?? null,
      verification_time: results.verification_time ?? null,
    },
    technical_details: null,
    confidence: verified ? 90 : 60,
    error: null,
  };
}
