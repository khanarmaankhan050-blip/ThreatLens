// Next.js Route Handler: POST /api/analyze/[type]
// Node.js runtime REQUIRED (not Edge) — uses dns, tls, net modules
// All API keys loaded from server environment variables ONLY

import { NextRequest, NextResponse } from "next/server";
import { analyzeWithVirusTotal } from "@/lib/server/integrations/virustotal";
import { analyzeWithGSB } from "@/lib/server/integrations/google-safe-browsing";
import { analyzeWithURLhaus } from "@/lib/server/integrations/urlhaus";
import { analyzeWithAbuseIPDB } from "@/lib/server/integrations/abuseipdb";
import { analyzeDns } from "@/lib/server/dns-analyzer";
import { analyzeTls } from "@/lib/server/tls-analyzer";
import { analyzeRedirects } from "@/lib/server/redirect-analyzer";
import { parseEmailHeaders, isEmailMessage } from "@/lib/server/email-header-parser";

import { validateUrlForFetching, isPrivateIP } from "@/lib/server/ssrf-guard";
import { calculateScore } from "@/lib/server/scoring/engine";
import type { EvidenceItem } from "@/lib/server/scoring/engine";
import * as W from "@/lib/server/scoring/weights";
import type { IntegrationResult } from "@/lib/server/integrations/base";
import { errorResult } from "@/lib/server/integrations/base";
import {
  saveAnalysis, saveSourceResult, saveEvidenceItem,
  getAnalysis, getSourceResults, getEvidenceItems, initDb,
} from "@/lib/server/db";

export const runtime = "nodejs"; // Required for tls, dns, net modules
export const maxDuration = 55;   // Vercel max for hobby plan

// Rate limiting via in-memory store (for production use Upstash Redis)
const rateLimitMap = new Map<string, { count: number; resetAt: number }>();
const RATE_LIMIT = 10; // requests per minute per IP

function checkRateLimit(ip: string): boolean {
  const now = Date.now();
  const entry = rateLimitMap.get(ip);
  if (!entry || now > entry.resetAt) {
    rateLimitMap.set(ip, { count: 1, resetAt: now + 60000 });
    return true;
  }
  if (entry.count >= RATE_LIMIT) return false;
  entry.count++;
  return true;
}

function getClientIp(req: NextRequest): string {
  return (
    req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ??
    req.headers.get("x-real-ip") ??
    "unknown"
  );
}

// Classify indicator type
function classifyIndicator(indicator: string, requestedType: string): {
  valid: boolean;
  type: string;
  normalized: string;
  error?: string;
} {
  const trimmed = indicator.trim();

  if (requestedType === "email_message" || isEmailMessage(trimmed)) {
    return { valid: true, type: "email_message", normalized: trimmed };
  }

  if (requestedType === "url" || trimmed.startsWith("http://") || trimmed.startsWith("https://")) {
    try {
      const u = new URL(trimmed);
      return { valid: true, type: "url", normalized: u.toString() };
    } catch {
      return { valid: false, type: "url", normalized: trimmed, error: "Invalid URL format" };
    }
  }

  if (requestedType === "ip") {
    const ipv4 = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(trimmed);
    const ipv6 = trimmed.includes(":");
    if (!ipv4 && !ipv6) {
      return { valid: false, type: "ip", normalized: trimmed, error: "Invalid IP address format" };
    }
    return { valid: true, type: "ip", normalized: trimmed };
  }

  return { valid: false, type: requestedType, normalized: trimmed, error: "Unknown or unsupported indicator type" };
}

// Convert integration result to evidence items
function integrationToEvidence(
  result: IntegrationResult,
  analysisId: string
): EvidenceItem[] {
  const now = new Date().toISOString();
  if (result.status !== "ANALYZED" && result.status !== "NO_MATCH" && result.status !== "NOT_LISTED") {
    return [];
  }

  const items: EvidenceItem[] = [];

  if (result.source === "VirusTotal" && result.raw_summary) {
    const mal = result.raw_summary.malicious as number ?? 0;
    const sus = result.raw_summary.suspicious as number ?? 0;
    if (mal >= W.VIRUSTOTAL_MALICIOUS_THRESHOLD) {
      items.push({ evidence_type: "malicious", source: result.source, description: `${mal} security engines reported malicious`, weight: W.VIRUSTOTAL_MALICIOUS_WEIGHT, timestamp: now });
    } else if (sus > 0) {
      items.push({ evidence_type: "suspicious", source: result.source, description: `${sus} security engines reported suspicious`, weight: W.VIRUSTOTAL_SUSPICIOUS_WEIGHT, timestamp: now });
    } else if (result.finding === "clean" || result.finding === "not_found") {
      items.push({ evidence_type: "benign", source: result.source, description: "No malicious detections in VirusTotal", weight: W.VIRUSTOTAL_CLEAN_WEIGHT, timestamp: now });
    }
  }

  if (result.source === "Google Safe Browsing") {
    if (result.finding === "malicious") {
      items.push({ evidence_type: "malicious", source: result.source, description: "URL flagged by Google Safe Browsing", weight: W.GSB_MATCH_WEIGHT, timestamp: now });
    } else if (result.status === "NO_MATCH") {
      items.push({ evidence_type: "benign", source: result.source, description: "No unsafe match returned by Google Safe Browsing", weight: W.GSB_NO_MATCH_WEIGHT, timestamp: now });
    }
  }

  if (result.source === "URLhaus") {
    if (result.finding === "malicious") {
      items.push({ evidence_type: "malicious", source: result.source, description: `URL identified by URLhaus: ${result.raw_summary?.threat ?? "malware"}`, weight: W.URLHAUS_MALWARE_WEIGHT, timestamp: now });
    } else if (result.status === "NOT_LISTED") {
      items.push({ evidence_type: "benign", source: result.source, description: "URL not found in URLhaus malware database", weight: W.URLHAUS_NOT_LISTED_WEIGHT, timestamp: now });
    }
  }

  if (result.source === "AbuseIPDB" && result.confidence !== null) {
    if (result.confidence >= W.ABUSEIPDB_HIGH_CONFIDENCE_THRESHOLD) {
      items.push({ evidence_type: "malicious", source: result.source, description: `AbuseIPDB confidence score: ${result.confidence}%`, weight: W.ABUSEIPDB_HIGH_WEIGHT, timestamp: now });
    } else if (result.confidence >= W.ABUSEIPDB_MEDIUM_THRESHOLD) {
      items.push({ evidence_type: "suspicious", source: result.source, description: `AbuseIPDB confidence score: ${result.confidence}% (medium)`, weight: W.ABUSEIPDB_MEDIUM_WEIGHT, timestamp: now });
    } else {
      items.push({ evidence_type: "benign", source: result.source, description: `AbuseIPDB confidence score: ${result.confidence}% (low)`, weight: W.ABUSEIPDB_LOW_WEIGHT, timestamp: now });
    }
  }


  return items;
}

async function runAnalysis(type: string, indicator: string, normalized: string) {
  const evidence: EvidenceItem[] = [];
  const sourceResults: IntegrationResult[] = [];
  const now = () => new Date().toISOString();
  let dnsResult = null;
  let tlsResult = null;
  let redirectResult = null;
  let emailAuth = null;

  if (type === "url") {
    // SSRF check
    const ssrfCheck = await validateUrlForFetching(normalized);
    if (!ssrfCheck.safe) {
      throw new Error(`SSRF protection: ${ssrfCheck.reason}`);
    }

    const parsedUrl = new URL(normalized);
    const hostname = parsedUrl.hostname;

    // DNS
    dnsResult = await analyzeDns(hostname);

    // TLS
    if (normalized.startsWith("https://")) {
      tlsResult = await analyzeTls(hostname);
      if (tlsResult.valid && tlsResult.hostname_match) {
        evidence.push({ evidence_type: "benign", source: "TLS", description: "Valid TLS certificate with correct hostname", weight: W.TLS_VALID_WEIGHT, timestamp: now() });
      } else if (tlsResult.error && !tlsResult.error.includes("timeout")) {
        evidence.push({ evidence_type: "suspicious", source: "TLS", description: "Invalid or missing TLS certificate", weight: W.TLS_INVALID_WEIGHT, timestamp: now() });
      }
      if (!tlsResult.hostname_match && !tlsResult.error) {
        evidence.push({ evidence_type: "suspicious", source: "TLS", description: "TLS certificate hostname mismatch", weight: W.TLS_HOSTNAME_MISMATCH_WEIGHT, timestamp: now() });
      }
    }

    // Redirects
    redirectResult = await analyzeRedirects(normalized);
    if (redirectResult.chain.length > W.REDIRECT_CHAIN_LONG_THRESHOLD) {
      evidence.push({ evidence_type: "suspicious", source: "RedirectAnalyzer", description: `Long redirect chain: ${redirectResult.chain.length} hops`, weight: W.REDIRECT_CHAIN_LONG_WEIGHT, timestamp: now() });
    }

    // Threat intelligence (parallel)
    const [vtRes, gsbRes, uhRes] = await Promise.allSettled([
      analyzeWithVirusTotal(normalized, "url", process.env.VIRUSTOTAL_API_KEY),
      analyzeWithGSB(normalized, process.env.GOOGLE_SAFE_BROWSING_API_KEY),
      analyzeWithURLhaus(normalized, process.env.URLHAUS_AUTH_KEY),
    ]);

    for (const r of [vtRes, gsbRes, uhRes]) {
      if (r.status === "fulfilled") {
        sourceResults.push(r.value);
        evidence.push(...integrationToEvidence(r.value, ""));
      }
    }

    // AbuseIPDB on resolved IPs
    if (dnsResult.resolved_ips.length > 0) {
      const ip = dnsResult.resolved_ips[0];
      if (!isPrivateIP(ip)) {
        const abuseRes = await analyzeWithAbuseIPDB(ip, process.env.ABUSEIPDB_API_KEY);
        sourceResults.push(abuseRes);
        evidence.push(...integrationToEvidence(abuseRes, ""));
      }
    }


  } else if (type === "ip") {
    // Block analysis of private IPs
    if (isPrivateIP(normalized)) {
      throw new Error("Private/reserved IP addresses cannot be analyzed");
    }

    const [vtRes, abuseRes] = await Promise.allSettled([
      analyzeWithVirusTotal(normalized, "ip", process.env.VIRUSTOTAL_API_KEY),
      analyzeWithAbuseIPDB(normalized, process.env.ABUSEIPDB_API_KEY),
    ]);

    for (const r of [vtRes, abuseRes]) {
      if (r.status === "fulfilled") {
        sourceResults.push(r.value);
        evidence.push(...integrationToEvidence(r.value, ""));
      }
    }

  } else if (type === "email_message") {
    emailAuth = parseEmailHeaders(normalized);

    // -----------------------------------------------------------------------
    // Fix #4 — Authentication PASS is INFORMATIONAL, not benign evidence.
    // Phishing emails routinely pass SPF/DKIM/DMARC on lookalike domains.
    // A PASS proves the domain is correctly configured — not that it is safe.
    // FAIL still produces suspicious evidence (genuine negative signal).
    // -----------------------------------------------------------------------
    if (emailAuth.spf === "PASS") {
      evidence.push({ evidence_type: "informational", source: "EmailHeaders", description: "SPF check: PASS (domain is configured; does not prove message is legitimate)", weight: W.SPF_PASS_WEIGHT, timestamp: now() });
    } else if (emailAuth.spf === "FAIL" || emailAuth.spf === "SOFTFAIL") {
      evidence.push({ evidence_type: "suspicious", source: "EmailHeaders", description: `SPF check: ${emailAuth.spf} — sender may not be authorised to send from this domain`, weight: W.SPF_FAIL_WEIGHT, timestamp: now() });
    }

    if (emailAuth.dkim === "PASS") {
      evidence.push({ evidence_type: "informational", source: "EmailHeaders", description: "DKIM signature: PASS (signature valid; does not prove message is legitimate)", weight: W.DKIM_PASS_WEIGHT, timestamp: now() });
    } else if (emailAuth.dkim === "FAIL") {
      evidence.push({ evidence_type: "suspicious", source: "EmailHeaders", description: "DKIM signature: FAIL — message may have been tampered with or spoofed", weight: W.DKIM_FAIL_WEIGHT, timestamp: now() });
    }

    if (emailAuth.dmarc === "PASS") {
      evidence.push({ evidence_type: "informational", source: "EmailHeaders", description: "DMARC policy: PASS (policy satisfied; does not prove message is legitimate)", weight: W.DMARC_PASS_WEIGHT, timestamp: now() });
    } else if (emailAuth.dmarc === "FAIL") {
      evidence.push({ evidence_type: "suspicious", source: "EmailHeaders", description: "DMARC policy: FAIL — message failed domain-owner authentication policy", weight: W.DMARC_FAIL_WEIGHT, timestamp: now() });
    }

    if (emailAuth.reply_to_mismatch) {
      evidence.push({ evidence_type: "suspicious", source: "EmailHeaders", description: `Reply-To domain (${emailAuth.reply_to_domain}) differs from From domain (${emailAuth.from_domain})`, weight: W.REPLY_TO_MISMATCH_WEIGHT, timestamp: now() });
    }

    // -----------------------------------------------------------------------
    // Fix #7 — Count EmailHeaders as an analysis source so quality reflects
    // the header parse, not just external API calls.
    // -----------------------------------------------------------------------
    sourceResults.push({
      source: "EmailHeaders",
      status: "ANALYZED",
      checked_at: now(),
      indicator: emailAuth.from_domain ?? "email",
      indicator_type: "email_message",
      finding: null,
      severity: null,
      raw_summary: {
        spf: emailAuth.spf,
        dkim: emailAuth.dkim,
        dmarc: emailAuth.dmarc,
        reply_to_mismatch: emailAuth.reply_to_mismatch,
      },
      technical_details: null,
      confidence: null,
      error: null,
    });

    // -----------------------------------------------------------------------
    // Speed optimization: run DNS, AbuseIPDB (sender IP), URL threat-intel,
    // and Gemini AI all in parallel. Previously sequential — now concurrent.
    // -----------------------------------------------------------------------

    // Build parallel tasks
    const parallelTasks: Promise<void>[] = [];

    // Task 1: DNS lookup on sender domain
    if (emailAuth.from_domain) {
      parallelTasks.push(
        analyzeDns(emailAuth.from_domain).then((r) => { dnsResult = r; }).catch(() => {})
      );
    }

    // Task 2: AbuseIPDB on sender IP (if external)
    const senderIpTask: Promise<IntegrationResult | null> =
      emailAuth.sender_ip && !isPrivateIP(emailAuth.sender_ip)
        ? analyzeWithAbuseIPDB(emailAuth.sender_ip, process.env.ABUSEIPDB_API_KEY).catch(() => null)
        : Promise.resolve(null);

    // Task 3: URL threat-intel for extracted URLs (up to 3 — cap to keep response fast)
    const urlsToCheck = emailAuth.extracted_urls.slice(0, 3);
    const urlThreatTask: Promise<IntegrationResult[][]> = Promise.allSettled(
      urlsToCheck.map(async (url) => {
        const ssrfCheck = await validateUrlForFetching(url);
        if (!ssrfCheck.safe) return [];
        const checks = await Promise.allSettled([
          analyzeWithVirusTotal(url, "url", process.env.VIRUSTOTAL_API_KEY),
          analyzeWithGSB(url, process.env.GOOGLE_SAFE_BROWSING_API_KEY),
          analyzeWithURLhaus(url, process.env.URLHAUS_AUTH_KEY),
        ]);
        return checks
          .filter((r): r is PromiseFulfilledResult<IntegrationResult> => r.status === "fulfilled")
          .map((r) => r.value);
      })
    ).then((settled) =>
      settled
        .filter((r): r is PromiseFulfilledResult<IntegrationResult[]> => r.status === "fulfilled")
        .map((r) => r.value)
    );

    // Wait for all parallel tasks
    parallelTasks.push(senderIpTask.then(() => {}), urlThreatTask.then(() => {}));
    await Promise.allSettled(parallelTasks);

    // Process AbuseIPDB result
    const abuseRes = await senderIpTask;
    if (abuseRes) {
      sourceResults.push(abuseRes);
      evidence.push(...integrationToEvidence(abuseRes, ""));
    }

    // Process URL threat results
    const urlResults = await urlThreatTask;
    for (const urlGroup of urlResults) {
      for (const intResult of urlGroup) {
        sourceResults.push(intResult);
        evidence.push(...integrationToEvidence(intResult, ""));
      }
    }

    // -----------------------------------------------------------------------
    // Fix #6 — Convert phishing body signals into scored suspicious evidence.
    // Signals are weighted but never individually cause a malicious verdict.
    // Multiple signals accumulate to push score into SUSPICIOUS territory.
    // -----------------------------------------------------------------------
    const sig = emailAuth.phishing_signals;
    if (sig.urgency_count > 0) {
      const w = Math.min(sig.urgency_count * 5, 15); // max 15 pts
      evidence.push({ evidence_type: "suspicious", source: "ContentAnalysis", description: `${sig.urgency_count} urgency pattern(s) detected in email body`, weight: w, timestamp: now() });
    }
    if (sig.credential_request) {
      evidence.push({ evidence_type: "suspicious", source: "ContentAnalysis", description: "Email requests credentials, password, or account verification", weight: 15, timestamp: now() });
    }
    if (sig.suspicious_payment) {
      evidence.push({ evidence_type: "suspicious", source: "ContentAnalysis", description: "Email contains suspicious payment or financial transfer request", weight: 12, timestamp: now() });
    }
    if (sig.account_threat) {
      evidence.push({ evidence_type: "suspicious", source: "ContentAnalysis", description: "Email threatens account suspension or security incident", weight: 10, timestamp: now() });
    }
    if (sig.suspicious_instruction) {
      evidence.push({ evidence_type: "suspicious", source: "ContentAnalysis", description: "Email contains suspicious instructions (keep secret, do not reply, etc.)", weight: 8, timestamp: now() });
    }
    if (sig.impersonation_brands.length > 0) {
      evidence.push({ evidence_type: "informational", source: "ContentAnalysis", description: `Email mentions known brand(s): ${sig.impersonation_brands.slice(0, 5).join(", ")} — verify sender carefully`, weight: 5, timestamp: now() });
    }
  } // end email_message block

  // Fix #7 — Use actual source count including EmailHeaders synthetic result
  const successfulSources = sourceResults.filter(
    (r) => r.status === "ANALYZED" || r.status === "NO_MATCH" || r.status === "NOT_LISTED"
  ).length;

  const score = calculateScore(evidence, successfulSources);

  return { evidence, sourceResults, score, dnsResult, tlsResult, redirectResult, emailAuth };
}

export async function POST(
  req: NextRequest,
  context: { params: Promise<{ type: string }> }
) {
  const ip = getClientIp(req);

  if (!checkRateLimit(ip)) {
    return NextResponse.json(
      { error: "Rate limit exceeded. Please wait before submitting another request.", code: "RATE_LIMITED" },
      { status: 429 }
    );
  }

  const { type: rawType } = await context.params;
  const type = rawType === "email-message" ? "email_message" : rawType;
  const validTypes = ["url", "ip", "email_message"];

  if (!validTypes.includes(type)) {
    return NextResponse.json(
      { error: `Invalid analysis type: ${rawType}`, code: "INVALID_INPUT" },
      { status: 400 }
    );
  }

  let body: { indicator?: string };
  try {
    body = await req.json() as { indicator?: string };
  } catch {
    return NextResponse.json({ error: "Invalid JSON body", code: "INVALID_INPUT" }, { status: 400 });
  }

  const indicator = body.indicator;
  if (!indicator || typeof indicator !== "string" || !indicator.trim()) {
    return NextResponse.json({ error: "indicator is required", code: "INVALID_INPUT" }, { status: 400 });
  }
  if (indicator.length > 100000) {
    return NextResponse.json({ error: "Indicator too long (max 100000 chars)", code: "INVALID_INPUT" }, { status: 400 });
  }

  const classified = classifyIndicator(indicator, type);
  if (!classified.valid) {
    return NextResponse.json({ error: classified.error ?? "Invalid indicator", code: "VALIDATION_ERROR" }, { status: 400 });
  }

  try {
    await initDb();
    const { evidence, sourceResults, score, dnsResult, tlsResult, redirectResult, emailAuth } =
      await runAnalysis(classified.type, indicator, classified.normalized);

    const analysisId = await saveAnalysis({
      indicator: type === "email_message" ? `[Email Message] ${emailAuth?.subject ?? "No subject"}` : classified.normalized,
      indicator_type: classified.type,
      normalized_indicator: classified.normalized.slice(0, 2000),
      safe_score: score.safe,
      suspicious_score: score.suspicious,
      malicious_score: score.malicious,
      risk_level: score.risk_level,
      analysis_quality: score.analysis_quality,
      insufficient_evidence: score.insufficient_evidence,
      sources_checked: sourceResults.length,
      sources_available: score.successful_sources,
    });

    await Promise.all([
      ...sourceResults.map((r) =>
        saveSourceResult({
          analysis_id: analysisId,
          source: r.source,
          status: r.status,
          finding: r.finding,
          severity: r.severity,
          raw_summary: r.raw_summary,
          checked_at: r.checked_at,
        })
      ),
      ...evidence.map((e) =>
        saveEvidenceItem({
          analysis_id: analysisId,
          evidence_type: e.evidence_type,
          source: e.source,
          description: e.description,
          weight: e.weight,
          timestamp: e.timestamp,
        })
      ),
    ]);

    // Serialize for response — do NOT expose raw email body
    const responseIndicator =
      classified.type === "email_message"
        ? `[Email Message] ${emailAuth?.subject ?? "No subject"}`
        : classified.normalized;

    return NextResponse.json({
      id: analysisId,
      indicator: responseIndicator,
      indicator_type: classified.type,
      normalized_indicator: responseIndicator,
      created_at: new Date().toISOString(),
      score: {
        safe: score.safe,
        suspicious: score.suspicious,
        malicious: score.malicious,
        risk_level: score.risk_level,
        analysis_quality: score.analysis_quality,
        insufficient_evidence: score.insufficient_evidence,
      },
      sources: sourceResults.map((r) => ({
        source: r.source,
        status: r.status,
        checked_at: r.checked_at,
        finding: r.finding,
        severity: r.severity,
        raw_summary: r.raw_summary,
        error: r.error,
      })),
      evidence: evidence.map((e) => ({
        evidence_type: e.evidence_type,
        source: e.source,
        description: e.description,
        weight: e.weight,
        timestamp: e.timestamp,
      })),
      dns: dnsResult,
      tls: tlsResult,
      redirect_chain: redirectResult?.chain ?? [],
      email_auth: emailAuth
        ? {
            spf: emailAuth.spf,
            dkim: emailAuth.dkim,
            dmarc: emailAuth.dmarc,
            from_domain: emailAuth.from_domain,
            reply_to_domain: emailAuth.reply_to_domain,
            reply_to_mismatch: emailAuth.reply_to_mismatch,
            sender_ip: emailAuth.sender_ip,
            extracted_urls: emailAuth.extracted_urls ?? [],
          }
        : null,
      extracted_links: emailAuth?.extracted_urls ?? [],
      sources_checked: sourceResults.length,
      sources_available: score.successful_sources,
      analysis_note:
        score.insufficient_evidence
          ? "Insufficient evidence to calculate a meaningful score."
          : score.successful_sources < sourceResults.length
          ? `Analysis completed with ${score.successful_sources} of ${sourceResults.length} sources available.`
          : "Analysis based on available threat-intelligence evidence.",
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : "Unknown error";
    // Don't expose internal errors — log and return generic message
    console.error("[analyze] Error:", message);

    // Return safe user-facing error
    if (message.startsWith("SSRF protection") || message.startsWith("Private/reserved")) {
      return NextResponse.json({ error: message, code: "VALIDATION_ERROR" }, { status: 400 });
    }

    return NextResponse.json(
      { error: "Analysis failed. Please try again.", code: "ANALYSIS_FAILED" },
      { status: 500 }
    );
  }
}
