import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { runStatusChecks } from "../../../app/api/status/route";

describe("API Status Monitoring (runStatusChecks)", () => {
  const originalEnv = { ...process.env };
  const originalFetch = globalThis.fetch;

  beforeEach(() => {
    vi.restoreAllMocks();
    process.env = { ...originalEnv };
  });

  afterEach(() => {
    process.env = originalEnv;
    globalThis.fetch = originalFetch;
  });

  it("reports NOT_CONFIGURED when API keys are missing", async () => {
    delete process.env.VIRUSTOTAL_API_KEY;
    delete process.env.ABUSEIPDB_API_KEY;
    delete process.env.GOOGLE_SAFE_BROWSING_API_KEY;
    delete process.env.URLHAUS_AUTH_KEY;

    globalThis.fetch = vi.fn().mockResolvedValue(new Response("{}", { status: 200 }));

    const result = await runStatusChecks();
    const vt = result.services.find((s) => s.service === "VirusTotal");
    const abuse = result.services.find((s) => s.service === "AbuseIPDB");
    const gsb = result.services.find((s) => s.service === "Google Safe Browsing");

    expect(vt?.status).toBe("NOT_CONFIGURED");
    expect(abuse?.status).toBe("NOT_CONFIGURED");
    expect(gsb?.status).toBe("NOT_CONFIGURED");
    expect(vt?.configured).toBe(false);
    expect(abuse?.configured).toBe(false);
  });

  it("never reports ONLINE when upstream API returns 401 or 500", async () => {
    process.env.VIRUSTOTAL_API_KEY = "test-vt";
    process.env.ABUSEIPDB_API_KEY = "test-abuse";
    process.env.GOOGLE_SAFE_BROWSING_API_KEY = "test-gsb";
    process.env.URLHAUS_AUTH_KEY = "test-uh";

    globalThis.fetch = vi.fn().mockImplementation((url: string) => {
      if (url.includes("virustotal")) return Promise.resolve(new Response("{}", { status: 401 }));
      if (url.includes("abuseipdb")) return Promise.resolve(new Response("{}", { status: 500 }));
      if (url.includes("safebrowsing")) return Promise.resolve(new Response("{}", { status: 400 }));
      return Promise.resolve(new Response("{}", { status: 403 }));
    });

    const result = await runStatusChecks();
    for (const s of result.services) {
      expect(s.status).not.toBe("ONLINE");
      expect(s.status).not.toBe("CONFIGURED");
      expect(s.error).toBeTruthy();
    }
    expect(result.services.find((s) => s.service === "VirusTotal")?.status).toBe("INVALID_KEY");
    expect(result.services.find((s) => s.service === "AbuseIPDB")?.status).toBe("UNAVAILABLE");
    expect(result.services.find((s) => s.service === "Google Safe Browsing")?.status).toBe("INVALID_KEY");
    expect(result.services.find((s) => s.service === "URLhaus")?.status).toBe("INVALID_KEY");
  });

  it("reports ONLINE with response time when APIs return 200 OK", async () => {
    process.env.VIRUSTOTAL_API_KEY = "test-vt";
    process.env.ABUSEIPDB_API_KEY = "test-abuse";
    process.env.GOOGLE_SAFE_BROWSING_API_KEY = "test-gsb";
    process.env.URLHAUS_AUTH_KEY = "test-uh";

    globalThis.fetch = vi.fn().mockImplementation(() =>
      Promise.resolve(new Response("{}", { status: 200 }))
    );

    const result = await runStatusChecks();
    for (const s of result.services) {
      expect(s.status).toBe("ONLINE");
      expect(s.error).toBeNull();
      expect(typeof s.response_time_ms).toBe("number");
    }
  });

  it("handles network failures and timeouts gracefully without throwing", async () => {
    process.env.VIRUSTOTAL_API_KEY = "test-vt";
    process.env.ABUSEIPDB_API_KEY = "test-abuse";
    delete process.env.GOOGLE_SAFE_BROWSING_API_KEY;
    delete process.env.URLHAUS_AUTH_KEY;

    const abortErr = new Error("Aborted");
    abortErr.name = "AbortError";

    globalThis.fetch = vi.fn().mockImplementation((url: string) => {
      if (url.includes("virustotal")) return Promise.reject(abortErr);
      return Promise.reject(new Error("ECONNREFUSED"));
    });

    const result = await runStatusChecks();
    expect(result.services.find((s) => s.service === "VirusTotal")?.status).toBe("TIMEOUT");
    expect(result.services.find((s) => s.service === "AbuseIPDB")?.status).toBe("UNAVAILABLE");
  });
});
