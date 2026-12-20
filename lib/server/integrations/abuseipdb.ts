// AbuseIPDB integration
// Official docs: https://www.abuseipdb.com/api

import {
  IntegrationResult,
  notConfigured,
  timeoutResult,
  errorResult,
  handleHttpStatus,
  fetchWithTimeout,
} from "./base";

// Category ID to name mapping from AbuseIPDB docs
const CATEGORY_NAMES: Record<number, string> = {
  1: "DNS Compromise",
  2: "DNS Poisoning",
  3: "Fraud Orders",
  4: "DDoS Attack",
  5: "FTP Brute-Force",
  6: "Ping of Death",
  7: "Phishing",
  8: "Fraud VoIP",
  9: "Open Proxy",
  10: "Web Spam",
  11: "Email Spam",
  12: "Blog Spam",
  13: "VPN IP",
  14: "Port Scan",
  15: "Hacking",
  16: "SQL Injection",
  17: "Spoofing",
  18: "Brute-Force",
  19: "Bad Web Bot",
  20: "Exploited Host",
  21: "Web App Attack",
  22: "SSH",
  23: "IoT Targeted",
};

export async function analyzeWithAbuseIPDB(
  ip: string,
  apiKey: string | undefined
): Promise<IntegrationResult> {
  if (!apiKey) return notConfigured("AbuseIPDB", ip, "ip");

  const params = new URLSearchParams({
    ipAddress: ip,
    maxAgeInDays: "90",
    verbose: "true",
  });

  let res: Response;
  try {
    res = await fetchWithTimeout(
      `https://api.abuseipdb.com/api/v2/check?${params}`,
      {
        headers: {
          Key: apiKey,
          Accept: "application/json",
        },
      },
      10000
    );
  } catch (err) {
    if (err instanceof Error && err.name === "AbortError") {
      return timeoutResult("AbuseIPDB", ip, "ip");
    }
    return errorResult("AbuseIPDB", ip, "ip", "ERROR", "Network error");
  }

  const httpErr = handleHttpStatus(res.status, "AbuseIPDB", ip, "ip");
  if (httpErr) return httpErr;

  if (!res.ok) {
    return errorResult("AbuseIPDB", ip, "ip", "API_ERROR", `HTTP ${res.status}`);
  }

  let data: Record<string, unknown>;
  try {
    data = await res.json() as Record<string, unknown>;
  } catch {
    return errorResult("AbuseIPDB", ip, "ip", "API_ERROR", "Invalid JSON response");
  }

  const d = data?.data as Record<string, unknown> | undefined;
  if (
    !d ||
    typeof d !== "object" ||
    typeof d.abuseConfidenceScore !== "number" ||
    !Number.isFinite(d.abuseConfidenceScore) ||
    d.abuseConfidenceScore < 0 ||
    d.abuseConfidenceScore > 100
  ) {
    return errorResult("AbuseIPDB", ip, "ip", "API_ERROR", "Unexpected or invalid AbuseIPDB response structure");
  }

  const abuseScore = Math.round(d.abuseConfidenceScore);
  const totalReports =
    typeof d.totalReports === "number" && Number.isFinite(d.totalReports) && d.totalReports >= 0
      ? Math.round(d.totalReports)
      : 0;
  const lastReported = typeof d.lastReportedAt === "string" ? d.lastReportedAt : null;
  const countryCode = typeof d.countryCode === "string" ? d.countryCode : null;
  const isp = typeof d.isp === "string" ? d.isp : null;
  const usageType = typeof d.usageType === "string" ? d.usageType : null;
  const domain = typeof d.domain === "string" ? d.domain : null;
  const isTor = Boolean(d.isTor);
  const distinctUsers = typeof d.numDistinctUsers === "number" ? d.numDistinctUsers : null;
  const categories = Array.isArray(d.reports)
    ? (d.reports as Array<{ categories?: unknown }>)
        .flatMap((r) => (Array.isArray(r?.categories) ? r.categories : []))
        .filter((c): c is number => typeof c === "number")
        .map((c) => CATEGORY_NAMES[c] ?? `Category ${c}`)
    : [];
  const uniqueCategories = [...new Set(categories)];

  // NOTE: abuseConfidenceScore is AbuseIPDB's reputation metric, NOT a probability of malice
  let finding: IntegrationResult["finding"] = "clean";
  let severity: IntegrationResult["severity"] = "none";

  if (abuseScore >= 50) {
    finding = "malicious";
    severity = abuseScore >= 80 ? "high" : "medium";
  } else if (abuseScore >= 20) {
    finding = "suspicious";
    severity = "low";
  }

  return {
    source: "AbuseIPDB",
    status: "ANALYZED",
    checked_at: new Date().toISOString(),
    indicator: ip,
    indicator_type: "ip",
    finding,
    severity,
    raw_summary: {
      // Label clearly — this is NOT a probability of malice, it's AbuseIPDB's score
      abuse_confidence_score: abuseScore,
      abuse_confidence_score_note:
        "Source-specific reputation score from AbuseIPDB. Not a guaranteed indicator of malicious activity.",
      total_reports: totalReports,
      distinct_users: distinctUsers,
      last_reported_at: lastReported,
      report_categories: uniqueCategories,
      country_code: countryCode,
      isp,
      domain,
      usage_type: usageType,
      is_tor: isTor,
    },
    technical_details: null,
    confidence: abuseScore,
    error: null,
  };
}
