import { NextResponse } from "next/server";

export const runtime = "nodejs";

interface ServiceCheck {
  name: string;
  envKey: string;
  checkUrl?: string;
  checkFn?: () => Promise<{ status: string; responseTimeMs: number | null; error: string | null }>;
}

async function pingUrl(url: string, headers: Record<string, string>, timeoutMs = 5000) {
  const start = Date.now();
  const controller = new AbortController();
  const id = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { headers, signal: controller.signal, method: "GET" });
    clearTimeout(id);
    const elapsed = Date.now() - start;
    if (res.status === 429) return { status: "RATE_LIMITED", responseTimeMs: elapsed, error: "Rate limited" };
    if (res.status === 401 || res.status === 403) return { status: "INVALID_KEY", responseTimeMs: elapsed, error: "Invalid API key" };
    if (res.status >= 500) return { status: "UNAVAILABLE", responseTimeMs: elapsed, error: `HTTP ${res.status}` };
    return { status: "ONLINE", responseTimeMs: elapsed, error: null };
  } catch (err) {
    clearTimeout(id);
    if (err instanceof Error && err.name === "AbortError") {
      return { status: "TIMEOUT", responseTimeMs: null, error: "Request timed out" };
    }
    return { status: "UNAVAILABLE", responseTimeMs: null, error: "Network error" };
  }
}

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
    name: "Google Safe Browsing",
    envKey: "GOOGLE_SAFE_BROWSING_API_KEY",
    checkFn: async () => {
      const key = process.env.GOOGLE_SAFE_BROWSING_API_KEY;
      if (!key) return { status: "NOT_CONFIGURED", responseTimeMs: null, error: "API key not set" };
      // Just verify key format — a full lookup requires a URL
      return { status: "CONFIGURED", responseTimeMs: null, error: null };
    },
  },
  {
    name: "URLhaus",
    envKey: "URLHAUS_AUTH_KEY",
    checkFn: async () => {
      // URLhaus works without key
      const key = process.env.URLHAUS_AUTH_KEY;
      const start = Date.now();
      const controller = new AbortController();
      const id = setTimeout(() => controller.abort(), 5000);
      try {
        const res = await fetch("https://urlhaus-api.abuse.ch/v1/url/", {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded", ...(key ? { "Auth-Key": key } : {}) },
          body: "url=https%3A%2F%2Fexample.com",
          signal: controller.signal,
        });
        clearTimeout(id);
        return { status: "ONLINE", responseTimeMs: Date.now() - start, error: null };
      } catch {
        clearTimeout(id);
        return { status: "UNAVAILABLE", responseTimeMs: null, error: "Network error" };
      }
    },
  },
  {
    name: "AbuseIPDB",
    envKey: "ABUSEIPDB_API_KEY",
    checkFn: async () => {
      const key = process.env.ABUSEIPDB_API_KEY;
      if (!key) return { status: "NOT_CONFIGURED", responseTimeMs: null, error: "API key not set" };
      return pingUrl("https://api.abuseipdb.com/api/v2/check?ipAddress=8.8.8.8&maxAgeInDays=1", { Key: key, Accept: "application/json" });
    },
  },
];


export async function GET() {
  const checkedAt = new Date().toISOString();

  const results = await Promise.allSettled(
    SERVICES.map(async (s) => {
      const result = s.checkFn ? await s.checkFn() : { status: "NOT_CONFIGURED", responseTimeMs: null, error: "No check configured" };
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

  return NextResponse.json({ services, checked_at: checkedAt });
}
