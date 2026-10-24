// Gemini AI contextual analysis — email phishing detection
// Uses @google/genai SDK (server-side only — never called from client)
// API key read from process.env.GEMINI_API_KEY — never logged or returned to client
//
// Returns IntegrationResult (same shape as all other integrations).
// ALL failure modes → ERROR / RATE_LIMITED / INVALID_KEY / TIMEOUT — never SAFE.
// Gemini findings are SUPPLEMENTARY: confirmed malicious TI evidence is never overridden.
//
// Retry policy (Fix added):
//   • 503 SERVER_OVERLOADED and 429 RATE_LIMITED → retry with exponential backoff
//   • Max 2 retries (3 total attempts)
//   • Backoff: 1s, 3s (capped at 4s total extra wait inside the Vercel 55s limit)
//   • Retry-After header respected if present and ≤ 10s, otherwise capped at 4s
//   • All other errors (401, 403, 404, network) → immediate failure, no retry

import { GoogleGenAI } from "@google/genai";
import type { IntegrationResult } from "./base";
import { notConfigured, errorResult } from "./base";

const SOURCE = "GeminiAI";
const MODEL = "gemini-3.8-flash";
const INDICATOR_TYPE = "email_message";

// Retry configuration — only for transient server-side errors
const MAX_RETRIES = 2;           // 3 total attempts (1 initial + 2 retries)
const BACKOFF_MS = [1000, 3000]; // wait before retry 1, retry 2

// ---------------------------------------------------------------------------
// Gemini response schema (what we expect back as JSON)
// ---------------------------------------------------------------------------

export interface GeminiEmailVerdict {
  /** "phishing" | "suspicious" | "legitimate" | "uncertain" */
  verdict: string;
  /** 0-100 */
  confidence: number;
  /** Short list of threat categories detected */
  categories: string[];
  /** One-sentence reasoning (shown to user) */
  reasoning: string;
  /** Specific indicators found in the email */
  indicators: string[];
}

// ---------------------------------------------------------------------------
// Prompt builder
// ---------------------------------------------------------------------------

function buildPrompt(emailText: string, subject: string | null, fromDomain: string | null): string {
  // Truncate to avoid huge token bills — 6000 chars covers typical phishing emails
  const truncated = emailText.length > 6000 ? emailText.slice(0, 6000) + "\n[truncated]" : emailText;

  return `You are a cybersecurity expert specializing in email phishing analysis.

Analyze the following email for threats. Focus on:
- Phishing tactics (credential harvesting, account suspension threats, fake login pages)
- Payment fraud (wire transfer, gift card, invoice scams, BEC)
- Impersonation of known brands or executives
- Social engineering (urgency, fear, authority abuse)
- Suspicious instructions (keep secret, do not forward, reply only here)

Email metadata:
- Subject: ${subject ?? "(none)"}
- Sender domain: ${fromDomain ?? "(unknown)"}

Email text:
---
${truncated}
---

Respond ONLY with a JSON object — no markdown, no explanation outside the JSON:
{
  "verdict": "phishing" | "suspicious" | "legitimate" | "uncertain",
  "confidence": <integer 0-100>,
  "categories": ["credential_theft" | "payment_fraud" | "impersonation" | "urgency" | "suspicious_instruction" | "malware_delivery"],
  "reasoning": "<one concise sentence explaining your verdict>",
  "indicators": ["<specific phrase or pattern from the email that is suspicious>"]
}

Rules:
- Use "phishing" only when you are highly confident (≥80%) this is a phishing or fraud email.
- Use "suspicious" when indicators exist but certainty is lower (40-79%).
- Use "legitimate" only when the email is clearly benign (newsletter, transactional, personal).
- Use "uncertain" when you cannot determine with reasonable confidence.
- Do NOT mark an email as "legitimate" just because authentication headers passed.
- Do NOT guess or hallucinate — only report what you actually see in the text.
- "indicators" must quote actual phrases from the email — never invent them.
- If no threats are found, return empty arrays for categories and indicators.`;
}

// ---------------------------------------------------------------------------
// Error classification — returns the SourceStatus and a sanitized message.
// NEVER includes the API key in any output.
// ---------------------------------------------------------------------------

type ErrorClass = {
  status: "TIMEOUT" | "RATE_LIMITED" | "INVALID_KEY" | "API_ERROR" | "ERROR";
  message: string;
  /** true if this error class warrants a retry */
  retryable: boolean;
  /** optional Retry-After seconds extracted from the error */
  retryAfterSeconds?: number;
};

function classifyError(err: unknown): ErrorClass {
  if (!(err instanceof Error)) {
    return { status: "ERROR", message: "Unknown error from Gemini SDK", retryable: false };
  }

  const msg = err.message;

  // AbortController fired
  if (err.name === "AbortError" || msg.includes("aborted") || msg.includes("abort")) {
    return { status: "TIMEOUT", message: "Gemini API request timed out", retryable: false };
  }

  // Try to extract HTTP status code embedded in SDK error messages
  // The @google/genai SDK embeds JSON like: {"error":{"code":503,...}}
  const codeMatch = msg.match(/"code"\s*:\s*(\d{3})/);
  const httpCode = codeMatch ? parseInt(codeMatch[1]) : null;

  // Also try to extract Retry-After from error if present
  const retryAfterMatch = msg.match(/retry[_-]after["\s:]+(\d+)/i);
  const retryAfterSeconds = retryAfterMatch
    ? Math.min(parseInt(retryAfterMatch[1]), 10) // cap at 10s
    : undefined;

  if (httpCode === 429 || msg.includes("429") || msg.toLowerCase().includes("quota") || msg.toLowerCase().includes("rate limit")) {
    return { status: "RATE_LIMITED", message: "Gemini API rate limit or quota exceeded", retryable: true, retryAfterSeconds };
  }
  if (httpCode === 503 || msg.includes("503") || msg.toLowerCase().includes("high demand") || msg.toLowerCase().includes("unavailable")) {
    return { status: "RATE_LIMITED", message: "Gemini API temporarily overloaded (503)", retryable: true, retryAfterSeconds };
  }
  if (httpCode === 401 || httpCode === 403 || msg.includes("401") || msg.includes("403") || msg.toLowerCase().includes("api key") || msg.toLowerCase().includes("unauthorized")) {
    return { status: "INVALID_KEY", message: "Gemini API key invalid or unauthorized", retryable: false };
  }
  if (httpCode === 404 || msg.includes("404") || msg.toLowerCase().includes("not found")) {
    return { status: "API_ERROR", message: "Gemini model not found — check model name", retryable: false };
  }
  if ((httpCode !== null && httpCode >= 500) || msg.includes("500") || msg.includes("502")) {
    return { status: "API_ERROR", message: `Gemini API server error (HTTP ${httpCode ?? "5xx"})`, retryable: true };
  }

  // Generic network errors — treat as transient
  if (msg.includes("ECONNRESET") || msg.includes("ECONNREFUSED") || msg.includes("ETIMEDOUT") || msg.includes("fetch failed") || msg.includes("socket hang")) {
    return { status: "ERROR", message: "Network error reaching Gemini API", retryable: false };
  }

  return { status: "ERROR", message: `Gemini analysis failed: ${msg.slice(0, 80)}`, retryable: false };
}

// ---------------------------------------------------------------------------
// Single attempt — one generateContent call
// ---------------------------------------------------------------------------

async function attemptGenerate(
  ai: GoogleGenAI,
  prompt: string
): Promise<{ text: string }> {
  const response = await ai.models.generateContent({
    model: MODEL,
    contents: prompt,
    config: {
      temperature: 0.1,
      maxOutputTokens: 512,
      responseMimeType: "application/json",
    },
  });
  return { text: response.text ?? "" };
}

// ---------------------------------------------------------------------------
// Main exported function
// ---------------------------------------------------------------------------

export async function analyzeWithGemini(
  emailText: string,
  subject: string | null,
  fromDomain: string | null,
  apiKey: string | undefined,
  /** Override backoff delays (ms) per retry attempt. Pass [0,0] in tests. */
  _backoffMs: number[] = BACKOFF_MS
): Promise<IntegrationResult> {
  const now = new Date().toISOString();

  if (!apiKey || apiKey.trim() === "") {
    return notConfigured(SOURCE, "[email]", INDICATOR_TYPE);
  }

  // Label stored in DB — not the full email, never the key
  const indicatorLabel = subject ? `[Email] ${subject.slice(0, 100)}` : "[Email Message]";

  const ai = new GoogleGenAI({ apiKey });
  const prompt = buildPrompt(emailText, subject, fromDomain);

  let lastErrorClass: ErrorClass | null = null;
  const totalAttempts = MAX_RETRIES + 1;

  for (let attempt = 0; attempt < totalAttempts; attempt++) {
    // Exponential backoff before retry (not before first attempt)
    if (attempt > 0 && lastErrorClass) {
      const backoffMs = lastErrorClass.retryAfterSeconds != null
        ? lastErrorClass.retryAfterSeconds * 1000
        : _backoffMs[attempt - 1] ?? 3000;
      await new Promise((resolve) => setTimeout(resolve, backoffMs));
    }

    try {
      const { text: rawText } = await attemptGenerate(ai, prompt);

      // ── Parse JSON response ────────────────────────────────────────────────
      let parsed: GeminiEmailVerdict;
      try {
        const cleaned = rawText
          .replace(/^```(?:json)?\s*/i, "")
          .replace(/\s*```\s*$/i, "")
          .trim();
        parsed = JSON.parse(cleaned) as GeminiEmailVerdict;
      } catch {
        return errorResult(
          SOURCE, indicatorLabel, INDICATOR_TYPE, "API_ERROR",
          `Gemini returned non-JSON response (${rawText.slice(0, 120)})`
        );
      }

      // ── Validate required fields ───────────────────────────────────────────
      if (!parsed.verdict || typeof parsed.confidence !== "number") {
        return errorResult(
          SOURCE, indicatorLabel, INDICATOR_TYPE, "API_ERROR",
          "Gemini response missing required fields (verdict or confidence)"
        );
      }

      // ── Map verdict → finding / severity ──────────────────────────────────
      const verdict = parsed.verdict.toLowerCase();
      const confidence = Math.max(0, Math.min(100, Math.round(parsed.confidence)));

      let finding: IntegrationResult["finding"] = null;
      let severity: IntegrationResult["severity"] = null;

      if (verdict === "phishing") {
        finding = "malicious";
        severity = confidence >= 90 ? "critical" : confidence >= 70 ? "high" : "medium";
      } else if (verdict === "suspicious") {
        finding = "suspicious";
        severity = confidence >= 70 ? "medium" : "low";
      } else if (verdict === "legitimate") {
        // "legitimate" is informational ONLY — never adds safe-score points.
        // AI cannot see full TI data; its "clean" verdict must not cancel confirmed malicious findings.
        finding = "clean";
        severity = "none";
      }
      // "uncertain" or unknown → finding remains null

      return {
        source: SOURCE,
        status: "ANALYZED",
        checked_at: now,
        indicator: indicatorLabel,
        indicator_type: INDICATOR_TYPE,
        finding,
        severity,
        confidence,
        raw_summary: {
          verdict: parsed.verdict,
          confidence,
          categories: Array.isArray(parsed.categories) ? parsed.categories : [],
          reasoning: parsed.reasoning ?? "",
        },
        technical_details: {
          indicators: Array.isArray(parsed.indicators) ? parsed.indicators.slice(0, 10) : [],
          model: MODEL,
          attempts_used: attempt + 1,
        },
        error: null,
      };

    } catch (err) {
      lastErrorClass = classifyError(err);

      // Non-retryable → fail immediately
      if (!lastErrorClass.retryable || attempt === MAX_RETRIES) {
        break;
      }
      // Otherwise loop — backoff applied at top of next iteration
    }
  }

  // All attempts exhausted — return the last classified error
  const ec = lastErrorClass!;
  return errorResult(SOURCE, indicatorLabel, INDICATOR_TYPE, ec.status, ec.message);
}
