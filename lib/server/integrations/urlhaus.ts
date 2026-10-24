// URLhaus integration — abuse.ch malware URL database
// Official API docs: https://urlhaus-api.abuse.ch/
//
// Strategy: Two-stage lookup:
//   1. URL exact match  → MALICIOUS (high confidence — exact hit in malware DB)
//   2. Host lookup      → SUSPICIOUS (medium confidence — domain has reported malware paths,
//                         but the specific URL may be unrelated)
//
// Host lookup is SKIPPED for major platforms where user-uploaded content causes
// false positives (e.g. google.com via Google Drive, github.com, etc.)
//
// URLhaus is a MALWARE download database — it does NOT cover phishing pages.
// Phishing detection is handled by Google Safe Browsing and VirusTotal.

import {
  IntegrationResult,
  notConfigured,
  timeoutResult,
  errorResult,
  handleHttpStatus,
  fetchWithTimeout,
} from "./base";

const URLHAUS_API = "https://urlhaus-api.abuse.ch/v1";

// Major platforms/CDNs where user-uploaded content frequently appears in URLhaus
// even though the root domain is legitimate — skip host lookup for these.
const SKIP_HOST_LOOKUP = new Set([
  "google.com", "www.google.com", "drive.google.com", "docs.google.com",
  "sites.google.com", "googleapis.com", "storage.googleapis.com",
  "microsoft.com", "live.com", "onedrive.live.com", "sharepoint.com",
  "github.com", "raw.githubusercontent.com", "githubusercontent.com",
  "amazon.com", "amazonaws.com", "s3.amazonaws.com",
  "cloudflare.com", "pages.cloudflare.com",
  "discord.com", "discordapp.com", "cdn.discordapp.com",
  "telegram.org", "t.me",
  "dropbox.com", "dl.dropboxusercontent.com",
  "pastebin.com",
]);

function makeHeaders(authKey: string | undefined): Record<string, string> {
  const h: Record<string, string> = {
    "Content-Type": "application/x-www-form-urlencoded",
  };
  if (authKey) h["Auth-Key"] = authKey;
  return h;
}

function extractHostname(url: string): string | null {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return null;
  }
}

function threatToSeverity(threat: string | undefined): IntegrationResult["severity"] {
  if (threat === "botnet_cc") return "critical";
  if (threat === "malware_download") return "high";
  return "medium";
}

export async function analyzeWithURLhaus(
  url: string,
  authKey: string | undefined
): Promise<IntegrationResult> {
  const now = new Date().toISOString();
  const headers = makeHeaders(authKey);

  // ── Stage 1: Exact URL lookup ──────────────────────────────────────────────
  let urlData: Record<string, unknown> | null = null;
  try {
    const res = await fetchWithTimeout(
      `${URLHAUS_API}/url/`,
      { method: "POST", headers, body: new URLSearchParams({ url }).toString() },
      10000
    );
    const httpErr = handleHttpStatus(res.status, "URLhaus", url, "url");
    if (httpErr) return httpErr;
    if (res.ok) {
      urlData = await res.json() as Record<string, unknown>;
    }
  } catch (err) {
    if (err instanceof Error && err.name === "AbortError") {
      return timeoutResult("URLhaus", url, "url");
    }
    return errorResult("URLhaus", url, "url", "ERROR", "Network error");
  }

  const urlStatus = urlData?.query_status as string | undefined;

  // Exact URL found in malware database
  if (urlStatus === "is_listed") {
    const threat = urlData?.threat as string | undefined;
    return {
      source: "URLhaus",
      status: "ANALYZED",
      checked_at: now,
      indicator: url,
      indicator_type: "url",
      finding: "malicious",
      severity: threatToSeverity(threat),
      raw_summary: {
        match_type: "exact_url",
        threat: threat ?? null,
        tags: (urlData?.tags as string[]) ?? [],
        url_status: urlData?.url_status ?? null,
        date_added: urlData?.date_added ?? null,
        urlhaus_reference: urlData?.urlhaus_reference ?? null,
      },
      technical_details: null,
      confidence: 90,
      error: null,
    };
  }

  // ── Stage 2: Host lookup ──────────────────────────────────────────────────
  // Skipped for major hosting platforms to avoid false positives
  // (user-uploaded malware on Google Drive, GitHub etc.)
  const hostname = extractHostname(url);
  const skipHost = !hostname || SKIP_HOST_LOOKUP.has(hostname);

  if (!skipHost) {
    let hostData: Record<string, unknown> | null = null;
    try {
      const res = await fetchWithTimeout(
        `${URLHAUS_API}/host/`,
        { method: "POST", headers, body: new URLSearchParams({ host: hostname! }).toString() },
        10000
      );
      if (res.ok) {
        hostData = await res.json() as Record<string, unknown>;
      }
    } catch {
      // Non-fatal — fall through to NOT_LISTED
    }

    const hostStatus = hostData?.query_status as string | undefined;

    if (hostStatus === "ok" || hostStatus === "is_listed") {
      type URLEntry = { threat?: string };
      const urls = (hostData?.urls as URLEntry[]) ?? [];
      const threats = [...new Set(urls.map((u) => u.threat).filter(Boolean))] as string[];
      const topThreat =
        threats.includes("botnet_cc") ? "botnet_cc" :
        threats.includes("malware_download") ? "malware_download" :
        threats[0];
      const urlCount = (hostData?.urls_count as number) ?? urls.length;

      // Host match = SUSPICIOUS (not malicious) — the specific URL path may be unrelated
      // to the reported malware paths on the same host.
      return {
        source: "URLhaus",
        status: "ANALYZED",
        checked_at: now,
        indicator: url,
        indicator_type: "url",
        finding: "suspicious",
        severity: "low",
        raw_summary: {
          match_type: "host",
          host: hostname,
          threat: topThreat ?? null,
          urls_reported: urlCount,
          note: `Host ${hostname} has ${urlCount} malware URL(s) reported in URLhaus. This specific path was not confirmed — threat classified as suspicious.`,
        },
        technical_details: null,
        confidence: 60,
        error: null,
      };
    }
  }

  // ── Not found in either lookup ─────────────────────────────────────────────
  return {
    source: "URLhaus",
    status: "NOT_LISTED",
    checked_at: now,
    indicator: url,
    indicator_type: "url",
    finding: "not_listed",
    severity: "none",
    raw_summary: {
      note: "URL and host not found in URLhaus malware database",
      checked_url: true,
      checked_host: !skipHost,
    },
    technical_details: null,
    confidence: null,
    error: null,
  };
}
