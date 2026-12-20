import { NextResponse } from "next/server";

export const runtime = "nodejs";

interface ServiceCheck {
  name: string;
  envKey: string;
  checkFn: () => Promise<{ status: string; responseTimeMs: number | null; error: string | null }>;
}

async function pingUrl(url: string, headers: Record<string, string>, timeoutMs = 6000) {
  const start = Date.now();
  const controller = new AbortController();
  const id = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { headers, signal: controller.signal, method: "GET" });
    clearTimeout(id);
    const elapsed = Date.now() - start;
    if (res.status === 429) return { status: "RATE_LIMITED", responseTimeMs: elapsed, error: "Rate limit exceeded (HTTP 429)" };
    if (res.status === 401 || res.status === 403) return { status: "INVALID_KEY", responseTimeMs: elapsed, error: "Authentication failed — check API key" };
    if (!res.ok) return { status: "UNAVAILABLE", responseTimeMs: elapsed, error: `Request failed (HTTP ${res.status})` };
    return { status: "ONLINE", responseTimeMs: elapsed, error: null };
  } catch (err) {
    clearTimeout(id);
    if (err instanceof Error && err.name === "AbortError") {
      return { status: "TIMEOUT", responseTimeMs: null, error: "Request timed out" };
    }
    return { status: "UNAVAILABLE", responseTimeMs: null, error: "Network error reaching API" };
  }
}

export async function runStatusChecks() {
  const SERVICES: ServiceCheck[] = [
    {
      name: "VirusTotal",
      envKey: "VIRUSTOTAL_API_KEY",
      checkFn: async () => {
        const key = process.env.VIRUSTOTAL_API_KEY;
        if (!key) return { status: "NOT_CONFIGURED", responseTimeMs: null, error: "API key not set" };
        return pingUrl(
          "https://www.virustotal.com/api/v3/urls/aHR0cHM6Ly93d3cuZ29vZ2xlLmNvbQ",
          { "x-apikey": key }
        );
      },
    },
    {
      name: "AbuseIPDB",
      envKey: "ABUSEIPDB_API_KEY",
      checkFn: async () => {
        const key = process.env.ABUSEIPDB_API_KEY;
        if (!key) return { status: "NOT_CONFIGURED", responseTimeMs: null, error: "API key not set" };
        return pingUrl(
          "https://api.abuseipdb.com/api/v2/check?ipAddress=8.8.8.8&maxAgeInDays=1",
          { Key: key, Accept: "application/json" }
        );
      },
    },
    {
      name: "Google Safe Browsing",
      envKey: "GOOGLE_SAFE_BROWSING_API_KEY",
      checkFn: async () => {
        const key = process.env.GOOGLE_SAFE_BROWSING_API_KEY;
        if (!key) return { status: "NOT_CONFIGURED", responseTimeMs: null, error: "API key not set" };
        const start = Date.now();
        const controller = new AbortController();
        const id = setTimeout(() => controller.abort(), 6000);
        try {
          const res = await fetch(
            `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${key}`,
            {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                client: { clientId: "threatlens", clientVersion: "1.0.0" },
                threatInfo: {
                  threatTypes: ["MALWARE"],
                  platformTypes: ["ANY_PLATFORM"],
                  threatEntryTypes: ["URL"],
                  threatEntries: [{ url: "https://example.com" }],
                },
              }),
              signal: controller.signal,
            }
          );
          clearTimeout(id);
          const elapsed = Date.now() - start;
          if (res.status === 429) return { status: "RATE_LIMITED", responseTimeMs: elapsed, error: "Rate limit exceeded (HTTP 429)" };
          if (res.status === 400 || res.status === 401 || res.status === 403) {
            return { status: "INVALID_KEY", responseTimeMs: elapsed, error: `Invalid or unauthorized API key (HTTP ${res.status})` };
          }
          if (!res.ok) return { status: "UNAVAILABLE", responseTimeMs: elapsed, error: `Request failed (HTTP ${res.status})` };
          return { status: "ONLINE", responseTimeMs: elapsed, error: null };
        } catch (err) {
          clearTimeout(id);
          if (err instanceof Error && err.name === "AbortError") {
            return { status: "TIMEOUT", responseTimeMs: null, error: "Request timed out" };
          }
          return { status: "UNAVAILABLE", responseTimeMs: null, error: "Network error reaching API" };
        }
      },
    },
    {
      name: "URLhaus",
      envKey: "URLHAUS_AUTH_KEY",
      checkFn: async () => {
        const key = process.env.URLHAUS_AUTH_KEY;
        const start = Date.now();
        const controller = new AbortController();
        const id = setTimeout(() => controller.abort(), 6000);
        try {
          const res = await fetch("https://urlhaus-api.abuse.ch/v1/url/", {
            method: "POST",
            headers: {
              "Content-Type": "application/x-www-form-urlencoded",
              ...(key ? { "Auth-Key": key } : {}),
            },
            body: "url=https%3A%2F%2Fexample.com",
            signal: controller.signal,
          });
          clearTimeout(id);
          const elapsed = Date.now() - start;
          if (res.status === 429) return { status: "RATE_LIMITED", responseTimeMs: elapsed, error: "Rate limit exceeded (HTTP 429)" };
          if (res.status === 401 || res.status === 403) {
            return { status: "INVALID_KEY", responseTimeMs: elapsed, error: "Authentication failed — check URLhaus Auth-Key" };
          }
          if (!res.ok) return { status: "UNAVAILABLE", responseTimeMs: elapsed, error: `Request failed (HTTP ${res.status})` };
          return { status: "ONLINE", responseTimeMs: elapsed, error: null };
        } catch (err) {
          clearTimeout(id);
          if (err instanceof Error && err.name === "AbortError") {
            return { status: "TIMEOUT", responseTimeMs: null, error: "Request timed out" };
          }
          return { status: "UNAVAILABLE", responseTimeMs: null, error: "Network error reaching API" };
        }
      },
    },
  ];

  const checkedAt = new Date().toISOString();

  const results = await Promise.allSettled(
    SERVICES.map(async (s) => {
      const result = await s.checkFn();
      return {
        service: s.name,
        status: result.status,
        last_checked: checkedAt,
        response_time_ms: result.responseTimeMs,
        error: result.error,
        configured: Boolean(process.env[s.envKey]),
      };
    })
  );

  const services = results.map((r, i) => {
    if (r.status === "fulfilled") return r.value;
    return {
      service: SERVICES[i].name,
      status: "UNAVAILABLE",
      last_checked: checkedAt,
      response_time_ms: null,
      error: "Health check failed",
      configured: Boolean(process.env[SERVICES[i].envKey]),
    };
  });

  return { services, checked_at: checkedAt };
}

export async function GET() {
  const payload = await runStatusChecks();
  return NextResponse.json(payload);
}
