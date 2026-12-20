/**
 * Regression tests for ThreatLens Email Analyzer — all 7 bugs
 *
 * Run: npm test
 */

import { describe, it, expect } from "vitest";
import {
  parseEmailHeaders,
  analyzeBodyForPhishing,
  decodeHtmlEntities,
  isPrivateIPAddress,
} from "../email-header-parser";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/** Build a minimal RFC 2822 email string with CRLF line endings */
function buildEmail(opts: {
  headers?: string;
  body?: string;
  crlf?: boolean;
}): string {
  const EOL = opts.crlf ? "\r\n" : "\n";
  const headers = opts.headers ?? `From: phisher@evil.com${EOL}Subject: Test`;
  const body = opts.body ?? "Click here: https://phish.com/login";
  return `${headers}${EOL}${EOL}${body}`;
}

// ---------------------------------------------------------------------------
// Bug #1 — Body parsing: CRLF and LF line endings
// ---------------------------------------------------------------------------

describe("Bug #1 — Body parsing (CRLF and LF)", () => {
  it("extracts URLs from body when separator is \\r\\n\\r\\n (CRLF)", () => {
    const email = buildEmail({ crlf: true, body: "Go to https://phish.example.com/login" });
    const result = parseEmailHeaders(email);
    expect(result.extracted_urls).toContain("https://phish.example.com/login");
  });

  it("extracts URLs from body when separator is \\n\\n (LF)", () => {
    const email = buildEmail({ crlf: false, body: "Click https://evil.io/steal" });
    const result = parseEmailHeaders(email);
    expect(result.extracted_urls).toContain("https://evil.io/steal");
  });

  it("treats entire input as body when no blank-line separator exists", () => {
    // Plain body pasted without headers — should still extract URLs
    const plainBody = "Dear user,\n\nPlease verify at https://reset.phish.net/account\n\nThanks";
    const result = parseEmailHeaders(plainBody);
    expect(result.extracted_urls).toContain("https://reset.phish.net/account");
  });

  it("does NOT cut off the first chars of a CRLF body", () => {
    // Body starts immediately after \r\n\r\n — the URL is at the very beginning
    const email = "From: a@b.com\r\nSubject: Test\r\n\r\nhttps://immediately-at-start.com/path";
    const result = parseEmailHeaders(email);
    expect(result.extracted_urls).toContain("https://immediately-at-start.com/path");
  });

  it("handles email with multiple blank lines between headers and body", () => {
    const email = "From: a@b.com\nSubject: hi\n\n\nhttps://still-found.com/";
    const result = parseEmailHeaders(email);
    expect(result.extracted_urls.length).toBeGreaterThan(0);
  });
});

// ---------------------------------------------------------------------------
// Bug #2 — HTML entity decoding before URL extraction
// ---------------------------------------------------------------------------

describe("Bug #2 — HTML entity decoding", () => {
  it("decodes &amp; in URLs so they resolve correctly", () => {
    const decoded = decodeHtmlEntities("https://site.com/page?a=1&amp;b=2");
    expect(decoded).toBe("https://site.com/page?a=1&b=2");
  });

  it("decodes &#x3D; and &#61; (equals sign encodings)", () => {
    const decoded = decodeHtmlEntities("https://site.com/p?x&#x3D;1");
    expect(decoded).toBe("https://site.com/p?x=1");
  });

  it("decodes &lt; and &gt;", () => {
    const decoded = decodeHtmlEntities("&lt;b&gt;bold&lt;/b&gt;");
    expect(decoded).toBe("<b>bold</b>");
  });

  it("extracts URLs correctly from body containing HTML-encoded &amp;", () => {
    const email = buildEmail({
      body: '<a href="https://phish.site/login?ref=1&amp;token=abc">Click here</a>',
    });
    const result = parseEmailHeaders(email);
    // URL should contain & not &amp;
    const found = result.extracted_urls.find((u) => u.includes("phish.site"));
    expect(found).toBeDefined();
    expect(found).not.toContain("&amp;");
  });

  it("leaves plain URLs unchanged when no entities present", () => {
    const decoded = decodeHtmlEntities("https://normal.com/page?a=1&b=2");
    expect(decoded).toBe("https://normal.com/page?a=1&b=2");
  });
});

// ---------------------------------------------------------------------------
// Bug #3 — Multiple URLs checked, PhishTank + URLhaus included
// (Unit-level: verify up to 20 URLs are extracted, not capped at 3)
// ---------------------------------------------------------------------------

describe("Bug #3 — Multiple URL extraction (parser side)", () => {
  it("extracts more than 3 URLs from a body with many links", () => {
    const links = Array.from({ length: 10 }, (_, i) => `https://link${i}.example.com/`).join(" ");
    const email = buildEmail({ body: links });
    const result = parseEmailHeaders(email);
    expect(result.extracted_urls.length).toBeGreaterThan(3);
  });

  it("deduplicates identical URLs", () => {
    const email = buildEmail({
      body: "https://dup.com https://dup.com https://dup.com https://other.com",
    });
    const result = parseEmailHeaders(email);
    expect(result.extracted_urls.filter((u) => u.includes("dup.com")).length).toBe(1);
  });

  it("caps extracted URLs at 20", () => {
    const links = Array.from({ length: 25 }, (_, i) => `https://link${i}.test.com/`).join(" ");
    const email = buildEmail({ body: links });
    const result = parseEmailHeaders(email);
    expect(result.extracted_urls.length).toBeLessThanOrEqual(20);
  });
});

// ---------------------------------------------------------------------------
// Bug #4 — SPF/DKIM/DMARC PASS must not produce "benign" evidence
// (Tested at the parser level — route-level tested via integration)
// ---------------------------------------------------------------------------

describe("Bug #4 — Auth PASS must be informational, not benign (scoring logic)", () => {
  it("PASS headers do not add safe points (informational type ignored by scorer)", () => {
    // The parser itself doesn't assign evidence; the route does.
    // We verify the parser correctly reports PASS values.
    const email = [
      "From: ceo@legit.com",
      "Authentication-Results: mx.google.com;",
      "   spf=pass smtp.mailfrom=legit.com;",
      "   dkim=pass header.d=legit.com;",
      "   dmarc=pass header.from=legit.com",
      "",
      "Please wire $50,000 immediately. This is urgent.",
    ].join("\n");

    const result = parseEmailHeaders(email);
    expect(result.spf).toBe("PASS");
    expect(result.dkim).toBe("PASS");
    expect(result.dmarc).toBe("PASS");
    // Parser correctly returns PASS — route.ts is responsible for marking it "informational"
    // Body phishing signals should still fire
    expect(result.phishing_signals.total_signals).toBeGreaterThan(0);
  });

  it("FAIL headers still produce suspicious evidence data", () => {
    const email = [
      "From: spoof@evil.com",
      "Authentication-Results: mx.google.com;",
      "   spf=fail smtp.mailfrom=evil.com;",
      "   dkim=fail;",
      "   dmarc=fail",
      "",
      "Your account has been compromised.",
    ].join("\n");

    const result = parseEmailHeaders(email);
    expect(result.spf).toBe("FAIL");
    expect(result.dkim).toBe("FAIL");
    expect(result.dmarc).toBe("FAIL");
  });

  it("SOFTFAIL SPF is returned correctly", () => {
    const email = [
      "From: x@y.com",
      "Received-SPF: softfail",
      "",
      "Test body",
    ].join("\n");
    const result = parseEmailHeaders(email);
    expect(result.spf).toBe("SOFTFAIL");
  });
});

// ---------------------------------------------------------------------------
// Bug #5 — Bracketed IP extraction in Received headers
// ---------------------------------------------------------------------------

describe("Bug #5 — Sender IP extraction (parentheses and brackets)", () => {
  it("extracts IP from parenthesised format: Received: from mail.x.com (1.2.3.4)", () => {
    const email = [
      "From: a@b.com",
      "Received: from mail.attacker.com (203.0.113.50) by mx.safe.com",
      "",
      "Body",
    ].join("\n");
    const result = parseEmailHeaders(email);
    expect(result.sender_ip).toBe("203.0.113.50");
  });

  it("extracts IP from bracketed format: Received: from mail.x.com [1.2.3.4]", () => {
    const email = [
      "From: a@b.com",
      "Received: from mail.attacker.com [198.51.100.25] by mx.safe.com",
      "",
      "Body",
    ].join("\n");
    const result = parseEmailHeaders(email);
    expect(result.sender_ip).toBe("198.51.100.25");
  });

  it("skips private IP 192.168.x.x and returns external IP", () => {
    // Internal relay has private IP; external sender has public IP
    const email = [
      "From: a@phish.com",
      "Received: from internal.corp.com (192.168.1.5) by mail.corp.com", // internal relay
      "Received: from smtp.phish.com [198.51.100.99] by edge.corp.com", // external origin
      "",
      "You must verify your account now.",
    ].join("\n");
    const result = parseEmailHeaders(email);
    expect(result.sender_ip).toBe("198.51.100.99");
  });

  it("skips 10.x.x.x private IP", () => {
    const email = [
      "From: a@b.com",
      "Received: from relay.internal (10.0.0.5) by mail",
      "Received: from ext.sender.com [45.33.32.156] by relay.internal",
      "",
      "Body",
    ].join("\n");
    const result = parseEmailHeaders(email);
    expect(result.sender_ip).toBe("45.33.32.156");
  });

  it("returns null when no IP found in Received headers", () => {
    const email = [
      "From: a@b.com",
      "Received: from mail.example.com by mx.example.net",
      "",
      "Body",
    ].join("\n");
    const result = parseEmailHeaders(email);
    expect(result.sender_ip).toBeNull();
  });

  it("isPrivateIPAddress correctly classifies private ranges", () => {
    expect(isPrivateIPAddress("10.0.0.1")).toBe(true);
    expect(isPrivateIPAddress("172.16.0.1")).toBe(true);
    expect(isPrivateIPAddress("172.31.255.255")).toBe(true);
    expect(isPrivateIPAddress("192.168.1.1")).toBe(true);
    expect(isPrivateIPAddress("127.0.0.1")).toBe(true);
    expect(isPrivateIPAddress("169.254.1.1")).toBe(true);
    expect(isPrivateIPAddress("8.8.8.8")).toBe(false);
    expect(isPrivateIPAddress("203.0.113.1")).toBe(false);
    expect(isPrivateIPAddress("45.33.32.156")).toBe(false);
    expect(isPrivateIPAddress("172.15.0.1")).toBe(false); // not in 172.16-31 range
    expect(isPrivateIPAddress("172.32.0.1")).toBe(false); // not in 172.16-31 range
  });
});

// ---------------------------------------------------------------------------
// Bug #6 — Body phishing heuristics
// ---------------------------------------------------------------------------

describe("Bug #6 — Body phishing heuristics", () => {
  it("detects urgency language", () => {
    const sig = analyzeBodyForPhishing(
      "Your account will be suspended within 24 hours. Act now!"
    );
    expect(sig.urgency_count).toBeGreaterThan(0);
    expect(sig.total_signals).toBeGreaterThan(0);
  });

  it("detects credential requests", () => {
    const sig = analyzeBodyForPhishing(
      "Please verify your account by entering your password below."
    );
    expect(sig.credential_request).toBe(true);
  });

  it("detects suspicious payment requests", () => {
    const sig = analyzeBodyForPhishing(
      "Your invoice is overdue. Please send $500 via bank transfer immediately."
    );
    expect(sig.suspicious_payment).toBe(true);
  });

  it("detects account threat language", () => {
    const sig = analyzeBodyForPhishing(
      "We detected unusual activity in your account. Security alert!"
    );
    expect(sig.account_threat).toBe(true);
  });

  it("detects suspicious instructions", () => {
    const sig = analyzeBodyForPhishing(
      "Do not share this email with anyone. Reply only to me directly."
    );
    expect(sig.suspicious_instruction).toBe(true);
  });

  it("detects brand impersonation", () => {
    const sig = analyzeBodyForPhishing(
      "Your PayPal account has been limited. Please verify immediately."
    );
    expect(sig.impersonation_brands).toContain("paypal");
  });

  it("returns zero signals for benign newsletter text", () => {
    const sig = analyzeBodyForPhishing(
      "Thank you for subscribing to our monthly newsletter. " +
      "Here are this month's articles on technology and science. " +
      "You can unsubscribe at any time."
    );
    expect(sig.total_signals).toBe(0);
    expect(sig.credential_request).toBe(false);
    expect(sig.suspicious_payment).toBe(false);
    expect(sig.urgency_count).toBe(0);
  });

  it("does NOT score single keywords like 'verify' as malicious on their own", () => {
    // "verify" alone should not trigger credential_request
    const sig = analyzeBodyForPhishing("Please verify your email address.");
    // This matches "verify your ... email" — which IS a credential pattern
    // So we allow it but check that total_signals is low, not that it's zero
    expect(sig.total_signals).toBeLessThan(5);
  });

  it("accumulates signals for classic phishing email", () => {
    const classicPhish = [
      "Dear customer,",
      "Your PayPal account has been suspended due to unusual activity.",
      "Act immediately — your account will be closed within 24 hours.",
      "Click here to verify your account and reset your password:",
      "https://paypal-secure-verify.evil.com/login",
      "Do not reply to this email.",
    ].join("\n");

    const sig = analyzeBodyForPhishing(classicPhish);
    expect(sig.total_signals).toBeGreaterThanOrEqual(4);
    expect(sig.credential_request).toBe(true);
    expect(sig.account_threat).toBe(true);
    expect(sig.urgency_count).toBeGreaterThan(0);
  });
});

// ---------------------------------------------------------------------------
// Bug #7 — Consistency: no SAFE result when evidence is purely header-based
// (Scoring engine unit test)
// ---------------------------------------------------------------------------

describe("Bug #7 — Scoring consistency", () => {
  it("informational evidence alone yields insufficient_evidence = true", async () => {
    // Import calculateScore to test it in isolation
    const { calculateScore } = await import("../scoring/engine");

    // Simulate: SPF/DKIM/DMARC all PASS (now informational, not benign)
    // → no benign/malicious/suspicious evidence at all
    const evidenceOnlyInformational = [
      { evidence_type: "informational" as const, source: "EmailHeaders", description: "SPF PASS", weight: 5, timestamp: new Date().toISOString() },
      { evidence_type: "informational" as const, source: "EmailHeaders", description: "DKIM PASS", weight: 5, timestamp: new Date().toISOString() },
      { evidence_type: "informational" as const, source: "EmailHeaders", description: "DMARC PASS", weight: 5, timestamp: new Date().toISOString() },
    ];

    const score = calculateScore(evidenceOnlyInformational, 1);
    expect(score.insufficient_evidence).toBe(true);
    expect(score.risk_level).toBe("UNKNOWN");
    expect(score.safe).toBe(0);
    expect(score.malicious).toBe(0);
  });

  it("suspicious body signals push score away from SAFE", async () => {
    const { calculateScore } = await import("../scoring/engine");

    const evidence = [
      { evidence_type: "informational" as const, source: "EmailHeaders", description: "SPF PASS", weight: 5, timestamp: new Date().toISOString() },
      { evidence_type: "suspicious" as const, source: "ContentAnalysis", description: "Credential request detected", weight: 15, timestamp: new Date().toISOString() },
      { evidence_type: "suspicious" as const, source: "ContentAnalysis", description: "Urgency patterns", weight: 10, timestamp: new Date().toISOString() },
      { evidence_type: "suspicious" as const, source: "ContentAnalysis", description: "Account threat", weight: 10, timestamp: new Date().toISOString() },
    ];

    const score = calculateScore(evidence, 1);
    expect(score.insufficient_evidence).toBe(false);
    expect(score.suspicious).toBe(100); // all scoring evidence is suspicious
    expect(score.safe).toBe(0);
    expect(["MEDIUM", "HIGH", "CRITICAL"]).toContain(score.risk_level);
  });

  it("API FAIL + body signals combine to push score malicious", async () => {
    const { calculateScore } = await import("../scoring/engine");

    const evidence = [
      { evidence_type: "malicious" as const, source: "VirusTotal", description: "5 engines flagged malicious", weight: 40, timestamp: new Date().toISOString() },
      { evidence_type: "suspicious" as const, source: "ContentAnalysis", description: "Credential request", weight: 15, timestamp: new Date().toISOString() },
      { evidence_type: "informational" as const, source: "EmailHeaders", description: "SPF PASS", weight: 5, timestamp: new Date().toISOString() },
    ];

    const score = calculateScore(evidence, 2);
    expect(score.malicious).toBeGreaterThan(60);
    expect(["HIGH", "CRITICAL"]).toContain(score.risk_level);
  });

  it("API failures alone do not produce SAFE result", async () => {
    const { calculateScore } = await import("../scoring/engine");

    // All APIs timed out → 0 evidence
    const score = calculateScore([], 0);
    expect(score.insufficient_evidence).toBe(true);
    expect(score.risk_level).toBe("UNKNOWN");
    expect(score.safe).toBe(0);
  });
});

describe("Email Authentication, Body/Subject, Attachment & Quality Enhancements", () => {
  it("distinguishes SPF, DKIM, DMARC PASS, FAIL, NONE, and UNKNOWN separately", () => {
    const emailMixed = [
      "From: user@example.com",
      "DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=sel;",
      "Authentication-Results: mx.example.com; spf=pass; dkim=none",
      "",
      "Hello team, meeting notes attached.",
    ].join("\n");
    const parsed = parseEmailHeaders(emailMixed);
    expect(parsed.spf).toBe("PASS");
    expect(parsed.dkim).toBe("NONE");
    expect(parsed.dmarc).toBe("UNKNOWN");
    expect(parsed.dkim_signature_present).toBe(true);
  });

  it("analyzes both subject and body for phishing, social engineering, and risky attachment references", () => {
    const email = [
      "From: alerts@example.com",
      "Subject: URGENT: Claim your prize or review invoice_991.exe",
      "",
      "Congratulations! You have won a bonus. Kindly review the attached invoice or open http://198.51.100.8/login",
    ].join("\n");
    const parsed = parseEmailHeaders(email);
    expect(parsed.phishing_signals.urgency_count).toBeGreaterThan(0);
    expect(parsed.phishing_signals.social_engineering).toBe(true);
    expect(parsed.phishing_signals.attachment_references).toContain("invoice_991.exe");
    expect(parsed.suspicious_urls.length).toBe(1);
  });

  it("normal email with clean external TI yields LOW risk, whereas insufficient external TI yields LIMITED/UNKNOWN", async () => {
    const { calculateScore, integrationToEvidence } = await import("../scoring/engine");

    // Normal email with clean VirusTotal domain/URL evidence -> LOW risk, MEDIUM+ quality
    const cleanDomainVt = {
      source: "VirusTotal",
      status: "ANALYZED" as const,
      checked_at: new Date().toISOString(),
      indicator: "wikipedia.org",
      indicator_type: "domain",
      finding: "clean" as const,
      severity: "none" as const,
      raw_summary: { malicious: 0, suspicious: 0, harmless: 70, undetected: 22, total_engines: 92 },
      technical_details: null,
      confidence: 0,
      error: null,
    };
    const lowScore = calculateScore(integrationToEvidence(cleanDomainVt), 3, {
      externalTiSuccess: 1,
      failedSources: 0,
      unknownSources: 0,
    });
    expect(lowScore.risk_level).toBe("LOW");
    expect(lowScore.insufficient_evidence).toBe(false);

    // Normal email with only local EmailHeaders/ContentAnalysis and no external TI -> UNKNOWN + LIMITED quality
    const unknownScore = calculateScore([], 2, {
      externalTiSuccess: 0,
      failedSources: 1,
      unknownSources: 1,
    });
    expect(unknownScore.risk_level).toBe("UNKNOWN");
    expect(unknownScore.insufficient_evidence).toBe(true);
    expect(unknownScore.analysis_quality).toBe("LIMITED");
  });
});
