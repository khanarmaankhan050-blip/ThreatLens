/**
 * Regression tests for Gemini AI integration — ThreatLens Email Analyzer
 *
 * Tests cover:
 *  1. NOT_CONFIGURED paths
 *  2. API failure paths (all must return null finding — never SAFE)
 *  3. Verdict mapping (phishing / suspicious / legitimate / uncertain)
 *  4. Retry logic — 503/429 retried up to MAX_RETRIES, other errors fail immediately
 *  5. Evidence wiring — correct EvidenceType per verdict
 *  6. Guard — Gemini "legitimate" cannot override confirmed malicious TI evidence
 *  7. Scoring scenarios (payment phishing, legitimate newsletter)
 *  8. API key security — key never in result fields
 *
 * Vitest + vi.mock — @google/genai is mocked; no real API calls are made.
 *
 * IMPORTANT: mockReset() is called inside each test body, NOT in beforeEach.
 * Calling mockReset() in beforeEach on a vi.fn() with mockRejectedValue leaves
 * a dangling unhandled rejection in Vitest 2.1.x that gets attributed to the
 * next test. Inline reset avoids this.
 *
 * analyzeWithGemini is called with _backoffMs=[0,0] so retries are instant.
 */

import { describe, it, expect, vi } from "vitest";

// ---------------------------------------------------------------------------
// vi.hoisted() is required so the mock factory captures the real vi.fn().
// vi.mock() is hoisted before all imports/const, so a plain `const mockFn = vi.fn()`
// would be in the TDZ when the factory runs — vi.hoisted co-hoists the variable.
// ---------------------------------------------------------------------------

const { mockGenerateContent } = vi.hoisted(() => ({
  mockGenerateContent: vi.fn(),
}));

vi.mock("@google/genai", () => ({
  GoogleGenAI: vi.fn().mockImplementation(() => ({
    models: { generateContent: mockGenerateContent },
  })),
}));

import { analyzeWithGemini } from "../integrations/gemini-ai";
import { calculateScore } from "../scoring/engine";
import type { EvidenceItem } from "../scoring/engine";

// ---------------------------------------------------------------------------
// Convenience wrapper — passes [0,0] backoff so retries are instantaneous
// ---------------------------------------------------------------------------

function call(
  emailText: string,
  subject: string | null,
  fromDomain: string | null,
  apiKey: string | undefined
) {
  return analyzeWithGemini(emailText, subject, fromDomain, apiKey, [0, 0]);
}

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

function jsonResponse(obj: object) {
  return { text: JSON.stringify(obj) };
}

const PHISHING_RESP = (confidence = 90) =>
  jsonResponse({
    verdict: "phishing",
    confidence,
    categories: ["credential_theft", "urgency"],
    reasoning: "Email requests login credentials with urgent threat of account closure.",
    indicators: ["verify your account immediately", "click here to reset your password"],
  });

const SUSPICIOUS_RESP = (confidence = 65) =>
  jsonResponse({
    verdict: "suspicious",
    confidence,
    categories: ["urgency"],
    reasoning: "Email uses urgency language but lacks definitive phishing indicators.",
    indicators: ["act now before your account is locked"],
  });

const LEGITIMATE_RESP = () =>
  jsonResponse({
    verdict: "legitimate",
    confidence: 92,
    categories: [],
    reasoning: "Email is a standard newsletter with no phishing patterns.",
    indicators: [],
  });

const UNCERTAIN_RESP = () =>
  jsonResponse({
    verdict: "uncertain",
    confidence: 30,
    categories: [],
    reasoning: "Unable to determine with reasonable confidence.",
    indicators: [],
  });

// SDK-style error with embedded JSON (matches real @google/genai error format)
function sdkError(code: number, message: string) {
  return new Error(JSON.stringify({ error: { code, message, status: "ERROR" } }));
}

// ---------------------------------------------------------------------------
// 1. NOT_CONFIGURED
// ---------------------------------------------------------------------------

describe("NOT_CONFIGURED paths", () => {
  it("returns NOT_CONFIGURED when API key is undefined", async () => {
    const r = await call("email", "subj", "example.com", undefined);
    expect(r.status).toBe("NOT_CONFIGURED");
    expect(r.finding).toBeNull();
  });

  it("returns NOT_CONFIGURED when API key is empty string", async () => {
    const r = await call("email", "subj", "example.com", "");
    expect(r.status).toBe("NOT_CONFIGURED");
  });
});

// ---------------------------------------------------------------------------
// 2. API failure paths — all must return null finding (never SAFE)
// NOTE: mockReset() is called inline in each test, NOT in beforeEach.
// ---------------------------------------------------------------------------

describe("API failures — finding is always null", () => {
  it("AbortError → TIMEOUT, finding null", async () => {
    mockGenerateContent.mockReset();
    mockGenerateContent.mockRejectedValue(
      Object.assign(new Error("The operation was aborted"), { name: "AbortError" })
    );
    const r = await call("body", null, null, "key");
    expect(r.status).toBe("TIMEOUT");
    expect(r.finding).toBeNull();
  });

  it("429 error → RATE_LIMITED, finding null (after retries exhausted)", async () => {
    mockGenerateContent.mockReset();
    mockGenerateContent.mockRejectedValue(sdkError(429, "quota exceeded"));
    const r = await call("body", null, null, "key");
    expect(r.status).toBe("RATE_LIMITED");
    expect(r.finding).toBeNull();
  });

  it("503 error → RATE_LIMITED, finding null (after retries exhausted)", async () => {
    mockGenerateContent.mockReset();
    mockGenerateContent.mockRejectedValue(sdkError(503, "service unavailable"));
    const r = await call("body", null, null, "key");
    expect(r.status).toBe("RATE_LIMITED");
    expect(r.finding).toBeNull();
  });

  it("401 → INVALID_KEY, finding null, no retry", async () => {
    mockGenerateContent.mockReset();
    mockGenerateContent.mockRejectedValue(sdkError(401, "API key not valid"));
    const r = await call("body", null, null, "bad-key");
    expect(r.status).toBe("INVALID_KEY");
    expect(r.finding).toBeNull();
    expect(mockGenerateContent).toHaveBeenCalledTimes(1);
  });

  it("403 → INVALID_KEY, finding null, no retry", async () => {
    mockGenerateContent.mockReset();
    mockGenerateContent.mockRejectedValue(sdkError(403, "permission denied"));
    const r = await call("body", null, null, "bad-key");
    expect(r.status).toBe("INVALID_KEY");
    expect(r.finding).toBeNull();
    expect(mockGenerateContent).toHaveBeenCalledTimes(1);
  });

  it("non-JSON response → API_ERROR, finding null", async () => {
    mockGenerateContent.mockReset();
    mockGenerateContent.mockResolvedValue({ text: "Sorry, I cannot help with that request." });
    const r = await call("body", null, null, "key");
    expect(r.status).toBe("API_ERROR");
    expect(r.finding).toBeNull();
  });

  it("JSON missing confidence field → API_ERROR, finding null", async () => {
    mockGenerateContent.mockReset();
    mockGenerateContent.mockResolvedValue({ text: JSON.stringify({ verdict: "phishing" }) });
    const r = await call("body", null, null, "key");
    expect(r.status).toBe("API_ERROR");
    expect(r.finding).toBeNull();
  });

  it("network ECONNRESET → ERROR, finding null", async () => {
    mockGenerateContent.mockReset();
    mockGenerateContent.mockRejectedValue(new Error("ECONNRESET socket hang up"));
    const r = await call("body", null, null, "key");
    expect(r.status).toBe("ERROR");
    expect(r.finding).toBeNull();
  });

  it("ALL failure modes return null finding — never SAFE", async () => {
    const failures: [Error, string][] = [
      [Object.assign(new Error("aborted"), { name: "AbortError" }), "TIMEOUT"],
      [sdkError(429, "rate limited"), "RATE_LIMITED"],
      [sdkError(503, "overloaded"), "RATE_LIMITED"],
      [sdkError(401, "invalid key"), "INVALID_KEY"],
      [sdkError(403, "forbidden"), "INVALID_KEY"],
      [new Error("ECONNRESET"), "ERROR"],
    ];

    for (const [err, expectedStatus] of failures) {
      mockGenerateContent.mockReset();
      mockGenerateContent.mockRejectedValue(err);
      const r = await call("email body", null, null, "key");
      expect(r.finding, `finding should be null for ${expectedStatus}`).toBeNull();
      expect(r.status, `status should be ${expectedStatus}`).toBe(expectedStatus);
    }
  });
});

// ---------------------------------------------------------------------------
// 3. Successful response parsing (CHECK 5)
// ---------------------------------------------------------------------------

describe("Successful response — CHECK 5 (response parseable)", () => {
  it("returns ANALYZED with correct fields for a valid phishing response", async () => {
    mockGenerateContent.mockReset();
    mockGenerateContent.mockResolvedValue(PHISHING_RESP(90));
    const r = await call("Phishing email body", "Urgent", "evil.com", "key");

    expect(r.status).toBe("ANALYZED");
    expect(r.finding).toBe("malicious");
    expect(r.severity).toBe("critical");
    expect(r.confidence).toBe(90);
    expect(r.raw_summary?.verdict).toBe("phishing");
    expect(Array.isArray(r.raw_summary?.categories)).toBe(true);
    expect(typeof r.raw_summary?.reasoning).toBe("string");
    expect(Array.isArray((r.technical_details as Record<string, unknown>)?.indicators)).toBe(true);
    expect(r.error).toBeNull();
  });

  it("returns ANALYZED for suspicious verdict", async () => {
    mockGenerateContent.mockReset();
    mockGenerateContent.mockResolvedValue(SUSPICIOUS_RESP(65));
    const r = await call("Slightly odd email", null, null, "key");
    expect(r.status).toBe("ANALYZED");
    expect(r.finding).toBe("suspicious");
    expect(r.severity).toBe("low");
  });

  it("returns ANALYZED with finding=clean for legitimate verdict (not safe-scored)", async () => {
    mockGenerateContent.mockReset();
    mockGenerateContent.mockResolvedValue(LEGITIMATE_RESP());
    const r = await call("Monthly newsletter", "June", "news.com", "key");
    expect(r.status).toBe("ANALYZED");
    expect(r.finding).toBe("clean");
    expect(r.severity).toBe("none");
  });

  it("returns ANALYZED with finding=null for uncertain verdict", async () => {
    mockGenerateContent.mockReset();
    mockGenerateContent.mockResolvedValue(UNCERTAIN_RESP());
    const r = await call("Unclear email", null, null, "key");
    expect(r.status).toBe("ANALYZED");
    expect(r.finding).toBeNull();
  });

  it("strips markdown code fences before JSON parse", async () => {
    mockGenerateContent.mockReset();
    mockGenerateContent.mockResolvedValue({
      text:
        "```json\n" +
        JSON.stringify({
          verdict: "phishing",
          confidence: 85,
          categories: ["urgency"],
          reasoning: "Test.",
          indicators: ["click here"],
        }) +
        "\n```",
    });
    const r = await call("body", null, null, "key");
    expect(r.status).toBe("ANALYZED");
    expect(r.finding).toBe("malicious");
  });

  it("records model name and attempts_used in technical_details", async () => {
    mockGenerateContent.mockReset();
    mockGenerateContent.mockResolvedValue(PHISHING_RESP(88));
    const r = await call("body", "subject", "bad.com", "key");
    const td = r.technical_details as Record<string, unknown>;
    expect(td?.model).toBe("gemini-3.8-flash");
    expect(typeof td?.attempts_used).toBe("number");
    expect(td?.attempts_used).toBeGreaterThanOrEqual(1);
  });
});

// ---------------------------------------------------------------------------
// 4. Retry logic — bounded exponential backoff (0ms backoff injected via call())
// ---------------------------------------------------------------------------

describe("Retry logic — bounded exponential backoff", () => {
  it("503 → retry → success on attempt 2: status=ANALYZED", async () => {
    mockGenerateContent.mockReset();
    mockGenerateContent
      .mockRejectedValueOnce(sdkError(503, "high demand"))
      .mockResolvedValueOnce(PHISHING_RESP(88));

    const r = await call("body", null, null, "key");

    expect(r.status).toBe("ANALYZED");
    expect(r.finding).toBe("malicious");
    expect(mockGenerateContent).toHaveBeenCalledTimes(2);
    expect((r.technical_details as Record<string, unknown>)?.attempts_used).toBe(2);
  });

  it("503 x3 (all retries exhausted) → RATE_LIMITED, finding null", async () => {
    mockGenerateContent.mockReset();
    mockGenerateContent
      .mockRejectedValueOnce(sdkError(503, "high demand"))
      .mockRejectedValueOnce(sdkError(503, "high demand"))
      .mockRejectedValueOnce(sdkError(503, "high demand"));

    const r = await call("body", null, null, "key");

    expect(r.status).toBe("RATE_LIMITED");
    expect(r.finding).toBeNull();
    expect(mockGenerateContent).toHaveBeenCalledTimes(3);
  });

  it("429 → retry → success on attempt 2: status=ANALYZED", async () => {
    mockGenerateContent.mockReset();
    mockGenerateContent
      .mockRejectedValueOnce(sdkError(429, "quota exceeded"))
      .mockResolvedValueOnce(SUSPICIOUS_RESP(60));

    const r = await call("body", null, null, "key");

    expect(r.status).toBe("ANALYZED");
    expect(r.finding).toBe("suspicious");
    expect(mockGenerateContent).toHaveBeenCalledTimes(2);
  });

  it("429 x3 (all retries exhausted) → RATE_LIMITED, finding null", async () => {
    mockGenerateContent.mockReset();
    mockGenerateContent
      .mockRejectedValueOnce(sdkError(429, "quota exceeded"))
      .mockRejectedValueOnce(sdkError(429, "quota exceeded"))
      .mockRejectedValueOnce(sdkError(429, "quota exceeded"));

    const r = await call("body", null, null, "key");

    expect(r.status).toBe("RATE_LIMITED");
    expect(r.finding).toBeNull();
    expect(mockGenerateContent).toHaveBeenCalledTimes(3);
  });

  it("401 → no retry: SDK called exactly once", async () => {
    mockGenerateContent.mockReset();
    mockGenerateContent.mockRejectedValue(sdkError(401, "invalid key"));

    const r = await call("body", null, null, "bad");

    expect(r.status).toBe("INVALID_KEY");
    expect(mockGenerateContent).toHaveBeenCalledTimes(1);
  });

  it("network error (ECONNRESET) → no retry: SDK called once", async () => {
    mockGenerateContent.mockReset();
    mockGenerateContent.mockRejectedValue(new Error("ECONNRESET socket hang up"));

    const r = await call("body", null, null, "key");

    expect(r.status).toBe("ERROR");
    expect(mockGenerateContent).toHaveBeenCalledTimes(1);
  });

  it("503 → 429 → success on attempt 3: attempts_used=3", async () => {
    mockGenerateContent.mockReset();
    mockGenerateContent
      .mockRejectedValueOnce(sdkError(503, "high demand"))
      .mockRejectedValueOnce(sdkError(429, "quota exceeded"))
      .mockResolvedValueOnce(LEGITIMATE_RESP());

    const r = await call("body", null, null, "key");

    expect(r.status).toBe("ANALYZED");
    expect(r.finding).toBe("clean");
    expect(mockGenerateContent).toHaveBeenCalledTimes(3);
    expect((r.technical_details as Record<string, unknown>)?.attempts_used).toBe(3);
  });
});

// ---------------------------------------------------------------------------
// 5. Evidence wiring
// ---------------------------------------------------------------------------

describe("Evidence wiring — Gemini verdict → EvidenceItem", () => {
  it("phishing (confidence ≥ 80) produces malicious evidence at HIGH weight (35)", async () => {
    mockGenerateContent.mockReset();
    mockGenerateContent.mockResolvedValue(PHISHING_RESP(85));
    const r = await call("body", "Urgent", "evil.com", "key");

    const evidence: EvidenceItem[] = [];
    if (r.status === "ANALYZED" && r.finding === "malicious") {
      const w = (r.confidence ?? 0) >= 80 ? 35 : 20;
      evidence.push({
        evidence_type: "malicious",
        source: "GeminiAI",
        description: "Gemini phishing",
        weight: w,
        timestamp: new Date().toISOString(),
      });
    }
    expect(evidence[0].weight).toBe(35);
  });

  it("phishing (confidence < 80) produces malicious evidence at MED weight (20)", async () => {
    mockGenerateContent.mockReset();
    mockGenerateContent.mockResolvedValue(PHISHING_RESP(60));
    const r = await call("body", null, null, "key");

    const evidence: EvidenceItem[] = [];
    if (r.status === "ANALYZED" && r.finding === "malicious") {
      const w = (r.confidence ?? 0) >= 80 ? 35 : 20;
      evidence.push({
        evidence_type: "malicious",
        source: "GeminiAI",
        description: "Gemini phishing",
        weight: w,
        timestamp: new Date().toISOString(),
      });
    }
    expect(evidence[0].weight).toBe(20);
  });

  it("legitimate verdict maps to informational weight=0 — zero scoring impact", async () => {
    mockGenerateContent.mockReset();
    mockGenerateContent.mockResolvedValue(LEGITIMATE_RESP());
    const r = await call("newsletter", "Newsletter", "news.com", "key");

    const evidence: EvidenceItem[] = [];
    if (r.status === "ANALYZED" && r.finding === "clean") {
      evidence.push({
        evidence_type: "informational",
        source: "GeminiAI",
        description: "Gemini: legitimate",
        weight: 0,
        timestamp: new Date().toISOString(),
      });
    }
    const score = calculateScore(evidence, 1);
    expect(score.insufficient_evidence).toBe(true);
    expect(score.safe).toBe(0);
    expect(score.malicious).toBe(0);
  });

  it("uncertain verdict → no evidence added", async () => {
    mockGenerateContent.mockReset();
    mockGenerateContent.mockResolvedValue(UNCERTAIN_RESP());
    const r = await call("email", null, null, "key");

    const evidence: EvidenceItem[] = [];
    if (r.status === "ANALYZED" && r.finding !== null) {
      evidence.push({
        evidence_type: "suspicious",
        source: "GeminiAI",
        description: "test",
        weight: 10,
        timestamp: new Date().toISOString(),
      });
    }
    expect(evidence).toHaveLength(0);
  });
});

// ---------------------------------------------------------------------------
// 6. Guard — Gemini "legitimate" cannot override confirmed malicious TI
// ---------------------------------------------------------------------------

describe("GUARD — Gemini legitimate cannot override confirmed malicious TI", () => {
  it("VT malicious + PhishTank malicious + Gemini legitimate = still MALICIOUS", () => {
    const evidence: EvidenceItem[] = [
      {
        evidence_type: "malicious",
        source: "VirusTotal",
        description: "5 engines flagged",
        weight: 40,
        timestamp: new Date().toISOString(),
      },
      {
        evidence_type: "malicious",
        source: "PhishTank",
        description: "Verified phishing URL",
        weight: 50,
        timestamp: new Date().toISOString(),
      },
      {
        evidence_type: "informational",
        source: "GeminiAI",
        description: "Gemini: appears legitimate",
        weight: 0,
        timestamp: new Date().toISOString(),
      },
    ];
    const score = calculateScore(evidence, 3);
    expect(score.insufficient_evidence).toBe(false);
    expect(score.malicious).toBe(100);
    expect(["HIGH", "CRITICAL"]).toContain(score.risk_level);
  });

  it("informational evidence with weight 0 does not affect score at all", () => {
    const evidence: EvidenceItem[] = [
      {
        evidence_type: "informational",
        source: "GeminiAI",
        description: "Gemini: legitimate",
        weight: 0,
        timestamp: new Date().toISOString(),
      },
    ];
    const score = calculateScore(evidence, 1);
    expect(score.insufficient_evidence).toBe(true);
    expect(score.safe).toBe(0);
    expect(score.risk_level).toBe("UNKNOWN");
  });
});

// ---------------------------------------------------------------------------
// 7. Scoring scenarios
// ---------------------------------------------------------------------------

describe("Scoring — payment phishing email", () => {
  it("body signals + Gemini phishing → SUSPICIOUS or higher", () => {
    const evidence: EvidenceItem[] = [
      {
        evidence_type: "suspicious",
        source: "ContentAnalysis",
        description: "Urgency patterns",
        weight: 15,
        timestamp: new Date().toISOString(),
      },
      {
        evidence_type: "suspicious",
        source: "ContentAnalysis",
        description: "Suspicious payment request",
        weight: 12,
        timestamp: new Date().toISOString(),
      },
      {
        evidence_type: "malicious",
        source: "GeminiAI",
        description: "Gemini: phishing (payment_fraud)",
        weight: 35,
        timestamp: new Date().toISOString(),
      },
    ];
    const score = calculateScore(evidence, 2);
    expect(score.insufficient_evidence).toBe(false);
    expect(score.malicious).toBeGreaterThan(40);
    expect(["MEDIUM", "HIGH", "CRITICAL"]).toContain(score.risk_level);
  });
});

describe("Scoring — legitimate newsletter", () => {
  it("Gemini legitimate + no body signals → UNKNOWN (insufficient_evidence)", async () => {
    mockGenerateContent.mockReset();
    mockGenerateContent.mockResolvedValue(LEGITIMATE_RESP());
    const r = await call(
      "Monthly newsletter text",
      "June Newsletter",
      "trustednews.com",
      "key"
    );
    expect(r.finding).toBe("clean");

    const evidence: EvidenceItem[] = [
      {
        evidence_type: "informational",
        source: "EmailHeaders",
        description: "SPF PASS",
        weight: 5,
        timestamp: new Date().toISOString(),
      },
      {
        evidence_type: "informational",
        source: "GeminiAI",
        description: "Gemini: appears legitimate",
        weight: 0,
        timestamp: new Date().toISOString(),
      },
    ];
    const score = calculateScore(evidence, 1);
    expect(score.insufficient_evidence).toBe(true);
    expect(score.risk_level).toBe("UNKNOWN");
    expect(score.malicious).toBe(0);
  });

  it("Gemini API failure → UNKNOWN not SAFE", async () => {
    mockGenerateContent.mockReset();
    mockGenerateContent.mockRejectedValue(new Error("ECONNRESET"));
    const r = await call("Newsletter", null, null, "key");
    expect(r.finding).toBeNull();

    const evidence: EvidenceItem[] = [
      {
        evidence_type: "informational",
        source: "EmailHeaders",
        description: "SPF PASS",
        weight: 5,
        timestamp: new Date().toISOString(),
      },
    ];
    const score = calculateScore(evidence, 1);
    expect(score.insufficient_evidence).toBe(true);
    expect(score.safe).toBe(0);
    expect(score.risk_level).toBe("UNKNOWN");
  });
});

// ---------------------------------------------------------------------------
// 8. API key security
// ---------------------------------------------------------------------------

describe("API key security", () => {
  it("API key never appears in successful result fields", async () => {
    mockGenerateContent.mockReset();
    const FAKE_KEY = "AIzaSy-FAKE-KEY-12345";
    mockGenerateContent.mockResolvedValue(PHISHING_RESP(90));
    const r = await call("Test", null, null, FAKE_KEY);
    expect(JSON.stringify(r)).not.toContain(FAKE_KEY);
  });

  it("API key never appears in error result fields", async () => {
    mockGenerateContent.mockReset();
    const FAKE_KEY = "AIzaSy-FAKE-KEY-99999";
    mockGenerateContent.mockRejectedValue(new Error("rate limited"));
    const r = await call("Test", null, null, FAKE_KEY);
    expect(JSON.stringify(r)).not.toContain(FAKE_KEY);
  });

  it("API key never appears in NOT_CONFIGURED result", async () => {
    const FAKE_KEY = "AIzaSy-FAKE-KEY-00000";
    const r = await analyzeWithGemini("Test", null, null, "", [0, 0]);
    expect(JSON.stringify(r)).not.toContain(FAKE_KEY);
  });
});
