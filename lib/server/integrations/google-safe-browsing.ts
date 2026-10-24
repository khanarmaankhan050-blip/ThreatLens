// Google Safe Browsing API v4 integration
// Official docs: https://developers.google.com/safe-browsing/v4/lookup-api

import {
  IntegrationResult,
  notConfigured,
  timeoutResult,
  errorResult,
  handleHttpStatus,
  fetchWithTimeout,
} from "./base";

const GSB_ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find";

const THREAT_LISTS = [
  { threatType: "MALWARE", platformType: "ANY_PLATFORM", threatEntryType: "URL" },
  { threatType: "SOCIAL_ENGINEERING", platformType: "ANY_PLATFORM", threatEntryType: "URL" },
  { threatType: "UNWANTED_SOFTWARE", platformType: "ANY_PLATFORM", threatEntryType: "URL" },
  { threatType: "POTENTIALLY_HARMFUL_APPLICATION", platformType: "ANY_PLATFORM", threatEntryType: "URL" },
];

interface GSBMatch {
  threatType: string;
  platformType: string;
  threat: { url: string };
  cacheDuration: string;
  threatEntryType: string;
}

export async function analyzeWithGSB(
  url: string,
  apiKey: string | undefined
): Promise<IntegrationResult> {
  if (!apiKey) return notConfigured("Google Safe Browsing", url, "url");

  const body = {
    client: { clientId: "cyberanalyzer", clientVersion: "1.0.0" },
    threatInfo: {
      threatTypes: THREAT_LISTS.map((t) => t.threatType),
      platformTypes: ["ANY_PLATFORM"],
      threatEntryTypes: ["URL"],
      threatEntries: [{ url }],
    },
  };

  let res: Response;
  try {
    res = await fetchWithTimeout(
      `${GSB_ENDPOINT}?key=${apiKey}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      },
      10000
    );
  } catch (err) {
    if (err instanceof Error && err.name === "AbortError") {
      return timeoutResult("Google Safe Browsing", url, "url");
    }
    return errorResult("Google Safe Browsing", url, "url", "ERROR", "Network error");
  }

  const httpErr = handleHttpStatus(res.status, "Google Safe Browsing", url, "url");
  if (httpErr) return httpErr;

  if (!res.ok) {
    return errorResult("Google Safe Browsing", url, "url", "API_ERROR", `HTTP ${res.status}`);
  }

  let data: { matches?: GSBMatch[] };
  try {
    data = await res.json() as { matches?: GSBMatch[] };
  } catch {
    return errorResult("Google Safe Browsing", url, "url", "API_ERROR", "Invalid JSON response");
  }

  const matches = data.matches ?? [];

  if (matches.length === 0) {
    // No match returned — this is evidence of being clean, NOT a guarantee of safety
    return {
      source: "Google Safe Browsing",
      status: "NO_MATCH",
      checked_at: new Date().toISOString(),
      indicator: url,
      indicator_type: "url",
      finding: "clean",
      severity: "none",
      raw_summary: { note: "No unsafe match returned by Google Safe Browsing" },
      technical_details: null,
      confidence: null,
      error: null,
    };
  }

  const threatTypes = [...new Set(matches.map((m) => m.threatType))];
  const primaryThreat = matches[0].threatType;
  const severity =
    primaryThreat === "MALWARE" || primaryThreat === "SOCIAL_ENGINEERING"
      ? "high"
      : "medium";

  return {
    source: "Google Safe Browsing",
    status: "ANALYZED",
    checked_at: new Date().toISOString(),
    indicator: url,
    indicator_type: "url",
    finding: "malicious",
    severity,
    raw_summary: {
      threat_types: threatTypes,
      match_count: matches.length,
    },
    technical_details: {
      matches: matches.map((m) => ({
        threat_type: m.threatType,
        platform_type: m.platformType,
      })),
    },
    confidence: 95,
    error: null,
  };
}
