import { describe, it, expect, vi, afterEach } from "vitest";
import { classifyIpAddress, validateUrlForFetching } from "../ssrf-guard";
import { analyzeUrlPatterns } from "../url-analyzer";
import { analyzeBodyForPhishing } from "../email-header-parser";
import { calculateScore, integrationToEvidence, determineQuality } from "../scoring/engine";
import { analyzeWithVirusTotal } from "../integrations/virustotal";
import { analyzeWithAbuseIPDB } from "../integrations/abuseipdb";
import type { IntegrationResult } from "../integrations/base";

describe("IP Classification (Public, Private, Reserved, Documentation, Invalid)", () => {
  it("classifies public IPs accurately", () => {
    expect(classifyIpAddress("8.8.8.8")).toMatchObject({ category: "public", routable: true });
    expect(classifyIpAddress("1.1.1.1")).toMatchObject({ category: "public", routable: true });
  });

  it("classifies RFC 5737 documentation IP 203.0.113.10 as non-routable documentation", () => {
    const cls = classifyIpAddress("203.0.113.10");
    expect(cls.category).toBe("documentation");
    expect(cls.routable).toBe(false);
    expect(classifyIpAddress("192.0.2.10").category).toBe("documentation");
    expect(classifyIpAddress("198.51.100.10").category).toBe("documentation");
    expect(classifyIpAddress("2001:db8::1").category).toBe("documentation");
  });

  it("classifies private, loopback, link-local, and reserved IPs accurately", () => {
    expect(classifyIpAddress("192.168.1.10")).toMatchObject({ category: "private", routable: false });
    expect(classifyIpAddress("10.0.0.5")).toMatchObject({ category: "private", routable: false });
    expect(classifyIpAddress("172.16.5.4")).toMatchObject({ category: "private", routable: false });
    expect(classifyIpAddress("127.0.0.1")).toMatchObject({ category: "loopback", routable: false });
    expect(classifyIpAddress("169.254.169.254")).toMatchObject({ category: "link_local", routable: false });
    expect(classifyIpAddress("240.0.0.1")).toMatchObject({ category: "reserved", routable: false });
  });

  it("rejects invalid and malformed IP strings", () => {
    expect(classifyIpAddress("999.999.999.999").category).toBe("invalid");
    expect(classifyIpAddress("10.0.0.1abc").category).toBe("invalid");
    expect(classifyIpAddress("not-an-ip").category).toBe("invalid");
  });
});

describe("API Response Validation (VirusTotal & AbuseIPDB)", () => {
  const origFetch = globalThis.fetch;

  afterEach(() => {
    globalThis.fetch = origFetch;
  });

  it("rejects incomplete VirusTotal responses lacking last_analysis_stats", async () => {
    globalThis.fetch = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ data: { attributes: { reputation: 0 } } }), { status: 200 })
    );
    const res = await analyzeWithVirusTotal("8.8.8.8", "ip", "fake-key");
    expect(res.status).toBe("API_ERROR");
    expect(res.finding).toBeNull();
  });

  it("treats zero total VirusTotal engines as not_found (unknown), never clean", async () => {
    globalThis.fetch = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          data: {
            attributes: {
              last_analysis_stats: { malicious: 0, suspicious: 0, harmless: 0, undetected: 0, timeout: 0 },
            },
          },
        }),
        { status: 200 }
      )
    );
    const res = await analyzeWithVirusTotal("8.8.8.8", "ip", "fake-key");
    expect(res.finding).toBe("not_found");
    const ev = integrationToEvidence(res);
    expect(ev.every((e) => e.evidence_type !== "benign")).toBe(true);
  });

  it("rejects invalid AbuseIPDB response structure instead of defaulting to 0%", async () => {
    globalThis.fetch = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ data: { totalReports: 5 } }), { status: 200 })
    );
    const res = await analyzeWithAbuseIPDB("8.8.8.8", "fake-key");
    expect(res.status).toBe("API_ERROR");
    expect(res.finding).toBeNull();
  });

  it("does not interpret 0% AbuseIPDB confidence as zero total reports", async () => {
    globalThis.fetch = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          data: {
            abuseConfidenceScore: 0,
            totalReports: 7,
            countryCode: "US",
            isp: "Example ISP",
          },
        }),
        { status: 200 }
      )
    );
    const res = await analyzeWithAbuseIPDB("8.8.8.8", "fake-key");
    expect(res.status).toBe("ANALYZED");
    expect(res.raw_summary?.total_reports).toBe(7);

    const ev = integrationToEvidence(res);
    const desc = ev.map((e) => e.description).join(" ");
    expect(desc).toContain("7 historical reports");
    expect(desc).not.toContain("no abuse reports");
  });
});

describe("URL SSRF, Pattern Detection & Unreachable Handling", () => {
  it("blocks private/internal/unsupported URLs via SSRF guard", async () => {
    expect((await validateUrlForFetching("http://127.0.0.1/admin")).safe).toBe(false);
    expect((await validateUrlForFetching("http://localhost:8080")).safe).toBe(false);
    expect((await validateUrlForFetching("http://169.254.169.254/latest/meta-data")).safe).toBe(false);
    expect((await validateUrlForFetching("ftp://example.com/file")).safe).toBe(false);
  });

  it("flags controlled suspicious URL lexical patterns", () => {
    expect(analyzeUrlPatterns("http://198.51.100.5/login").suspicious_indicators.length).toBeGreaterThan(0);
    expect(analyzeUrlPatterns("https://google.com@evil.example/signin").has_userinfo_at).toBe(true);
    expect(analyzeUrlPatterns("https://xn--pypal-4ve.example/login").has_punycode).toBe(true);
    expect(analyzeUrlPatterns("https://www.wikipedia.org/wiki/Main_Page").suspicious_indicators).toHaveLength(0);
  });

  it("never classifies unreachable URLs as CLEAN when suppressBenign is enabled", () => {
    const gsbClean: IntegrationResult = {
      source: "Google Safe Browsing",
      status: "NO_MATCH",
      checked_at: new Date().toISOString(),
      indicator: "https://nonexistent.invalid",
      indicator_type: "url",
      finding: "clean",
      severity: "none",
      raw_summary: {},
      technical_details: null,
      confidence: null,
      error: null,
    };
    const uhClean: IntegrationResult = {
      ...gsbClean,
      source: "URLhaus",
      status: "NOT_LISTED",
      finding: "not_listed",
    };

    const ev = [
      ...integrationToEvidence(gsbClean, { suppressBenign: true }),
      ...integrationToEvidence(uhClean, { suppressBenign: true }),
    ];
    const score = calculateScore(ev, 2, { nonRoutable: true });
    expect(score.insufficient_evidence).toBe(true);
    expect(score.risk_level).toBe("UNKNOWN");
    expect(score.analysis_quality).toBe("LIMITED");
  });
});

describe("Email Detection, Deduplication & Classification Rules", () => {
  it("detects OTP requests and does not double-count account suspension in urgency", () => {
    const body = "Your account will be suspended. Please enter your OTP code right now.";
    const sig = analyzeBodyForPhishing(body);
    expect(sig.account_threat).toBe(true);
    expect(sig.otp_request).toBe(true);
    expect(sig.urgency_count).toBe(0);
  });

  it("never classifies suspicious email wording alone as MALICIOUS (caps at SUSPICIOUS)", () => {
    const score = calculateScore(
      [
        { evidence_type: "suspicious", source: "ContentAnalysis", description: "OTP request", weight: 15, timestamp: "t" },
        { evidence_type: "suspicious", source: "ContentAnalysis", description: "Urgency", weight: 10, timestamp: "t" },
        { evidence_type: "suspicious", source: "EmailHeaders", description: "SPF FAIL", weight: 15, timestamp: "t" },
      ],
      1
    );
    expect(score.suspicious).toBe(100);
    expect(score.malicious).toBe(0);
    expect(score.risk_level).toBe("MEDIUM"); // Displays as SUSPICIOUS, never MALICIOUS
  });

  it("deduplicates repeated evidence items so scores are not inflated", () => {
    const score = calculateScore(
      [
        { evidence_type: "benign", source: "Google Safe Browsing", description: "No unsafe match returned by Google Safe Browsing", weight: 15, timestamp: "t" },
        { evidence_type: "benign", source: "Google Safe Browsing", description: "No unsafe match returned by Google Safe Browsing", weight: 15, timestamp: "t" },
        { evidence_type: "benign", source: "Google Safe Browsing", description: "No unsafe match returned by Google Safe Browsing", weight: 15, timestamp: "t" },
      ],
      3
    );
    expect(score.breakdown?.benign_points).toBe(15);
    expect(score.breakdown?.deduplicated_count).toBe(2);
  });

  it("adjusts analysis quality based on errors, unknown sources, and non-routable flags", () => {
    expect(determineQuality(4, { failedSources: 0, unknownSources: 0 })).toBe("HIGH");
    expect(determineQuality(4, { failedSources: 0, unknownSources: 4 })).toBe("MEDIUM");
    expect(determineQuality(2, { nonRoutable: true })).toBe("LIMITED");
  });
});
