// Next.js Route Handler: POST /api/analyze/[type]
// Node.js runtime REQUIRED (not Edge) — uses dns, tls, net modules
// All API keys loaded from server environment variables ONLY

import { NextRequest, NextResponse } from "next/server";
import { isIP } from "net";
import { v4 as uuidv4 } from "uuid";
import { analyzeWithVirusTotal } from "@/lib/server/integrations/virustotal";
import { analyzeWithGSB } from "@/lib/server/integrations/google-safe-browsing";
import { analyzeWithURLhaus } from "@/lib/server/integrations/urlhaus";
import { analyzeWithAbuseIPDB } from "@/lib/server/integrations/abuseipdb";
import { analyzeDns } from "@/lib/server/dns-analyzer";
import { analyzeTls } from "@/lib/server/tls-analyzer";
import { analyzeRedirects } from "@/lib/server/redirect-analyzer";
import { analyzeUrlPatterns } from "@/lib/server/url-analyzer";
import { parseEmailHeaders, isEmailMessage } from "@/lib/server/email-header-parser";
import { errorResult } from "@/lib/server/integrations/base";

import { validateUrlForFetching, isPrivateIP, classifyIpAddress } from "@/lib/server/ssrf-guard";
import { calculateScore, deduplicateEvidence, integrationToEvidence } from "@/lib/server/scoring/engine";
import type { EvidenceItem } from "@/lib/server/scoring/engine";
import * as W from "@/lib/server/scoring/weights";
import type { IntegrationResult } from "@/lib/server/integrations/base";
import {
  saveAnalysis, saveSourceResult, saveEvidenceItem, initDb,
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
      if (u.protocol !== "http:" && u.protocol !== "https:") {
        return { valid: false, type: "url", normalized: trimmed, error: "Only http:// and https:// URLs are supported" };
      }
      return { valid: true, type: "url", normalized: u.toString() };
    } catch {
      return { valid: false, type: "url", normalized: trimmed, error: "Invalid URL format" };
    }
  }

  if (requestedType === "ip") {
    if (isIP(trimmed) === 0) {
      return { valid: false, type: "ip", normalized: trimmed, error: "Invalid IP address format" };
    }
    return { valid: true, type: "ip", normalized: trimmed };
  }

  return { valid: false, type: requestedType, normalized: trimmed, error: "Unknown or unsupported indicator type" };
}

async function runAnalysis(type: string, indicator: string, normalized: string) {
  const evidence: EvidenceItem[] = [];
  const sourceResults: IntegrationResult[] = [];
  const now = () => new Date().toISOString();
  let dnsResult = null;
  let tlsResult = null;
  let redirectResult = null;
  let emailAuth = null;
  let nonRoutable = false;
  let unreachableUrl = false;

  if (type === "url") {
    const parsedUrl = new URL(normalized);
    const hostname = parsedUrl.hostname;

    // SSRF check — always executed first, never bypassed
    const ssrfCheck = await validateUrlForFetching(normalized);
    const dnsFailedOnly = !ssrfCheck.safe && ssrfCheck.reason.startsWith("Cannot resolve hostname:");

    if (!ssrfCheck.safe && !dnsFailedOnly) {
      throw new Error(`SSRF protection: ${ssrfCheck.reason}`);
    }

    // Controlled lexical URL pattern analysis (suspicious signals only, never malicious alone)
    const urlPatterns = analyzeUrlPatterns(normalized);
    if (urlPatterns.suspicious_indicators.length > 0) {
      sourceResults.push({
        source: "URLPatterns",
        status: "ANALYZED",
        checked_at: now(),
        indicator: normalized,
        indicator_type: "url",
        finding: "suspicious",
        severity: "low",
        raw_summary: {
          indicators: urlPatterns.suspicious_indicators,
          has_ip_host: urlPatterns.has_ip_host,
          has_punycode: urlPatterns.has_punycode,
          has_userinfo_at: urlPatterns.has_userinfo_at,
        },
        technical_details: null,
        confidence: 55,
        error: null,
      });
      for (const desc of urlPatterns.suspicious_indicators) {
        evidence.push({
          evidence_type: "suspicious",
          source: "URLPatterns",
          description: desc,
          weight: 14,
          timestamp: now(),
        });
      }
    }

    // DNS lookup (public resolvers 8.8.8.8 / 1.1.1.1)
    dnsResult = await analyzeDns(hostname);

    if (dnsFailedOnly || (dnsResult.resolved_ips.length === 0 && dnsResult.cname_records.length === 0)) {
      unreachableUrl = true;
      sourceResults.push({
        source: "DNS",
        status: "ERROR",
        checked_at: now(),
        indicator: hostname,
        indicator_type: "url",
        finding: null,
        severity: null,
        raw_summary: { error: "DNS resolution failed — hostname could not be resolved" },
        technical_details: null,
        confidence: null,
        error: "Domain unreachable or does not exist (DNS lookup failed)",
      });
      evidence.push({
        evidence_type: "informational",
        source: "DNS",
        description: `Domain ${hostname} could not be resolved via DNS (unreachable or non-existent — not treated as clean)`,
        weight: 0,
        timestamp: now(),
      });
    } else {
      // Only connect outbound for TLS and redirects when SSRF guard confirmed public IPs
      if (normalized.startsWith("https://")) {
        tlsResult = await analyzeTls(hostname);
        if (tlsResult.valid && tlsResult.hostname_match) {
          evidence.push({ evidence_type: "benign", source: "TLS", description: "Valid TLS certificate with correct hostname", weight: W.TLS_VALID_WEIGHT, timestamp: now() });
        } else if (tlsResult.error && !tlsResult.error.includes("timeout")) {
          evidence.push({ evidence_type: "suspicious", source: "TLS", description: "Invalid or missing TLS certificate", weight: W.TLS_INVALID_WEIGHT, timestamp: now() });
        } else if (!tlsResult.valid && !tlsResult.error) {
          evidence.push({ evidence_type: "suspicious", source: "TLS", description: "TLS certificate is expired or not yet valid", weight: W.TLS_EXPIRED_WEIGHT, timestamp: now() });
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
    }

    // Threat intelligence (parallel — queries external reputation APIs, never connects to target URL)
    const [vtRes, gsbRes, uhRes] = await Promise.allSettled([
      analyzeWithVirusTotal(normalized, "url", process.env.VIRUSTOTAL_API_KEY),
      analyzeWithGSB(normalized, process.env.GOOGLE_SAFE_BROWSING_API_KEY),
      analyzeWithURLhaus(normalized, process.env.URLHAUS_AUTH_KEY),
    ]);

    for (const r of [vtRes, gsbRes, uhRes]) {
      if (r.status === "fulfilled") {
        sourceResults.push(r.value);
        // When URL failed DNS resolution (unreachable), do NOT let clean/not-listed responses classify it as CLEAN
        evidence.push(...integrationToEvidence(r.value, { suppressBenign: unreachableUrl }));
      }
    }

    // AbuseIPDB on resolved public IP (if any)
    if (!unreachableUrl && dnsResult.resolved_ips.length > 0) {
      const ip = dnsResult.resolved_ips[0];
      if (!isPrivateIP(ip)) {
        const abuseRes = await analyzeWithAbuseIPDB(ip, process.env.ABUSEIPDB_API_KEY);
        sourceResults.push(abuseRes);
        evidence.push(...integrationToEvidence(abuseRes));
      }
    }

  } else if (type === "ip") {
    const ipClass = classifyIpAddress(normalized);

    if (ipClass.category === "invalid") {
      throw new Error("Invalid IP address format");
    }

    if (ipClass.category === "documentation") {
      // RFC 5737 / RFC 3849 documentation IPs (e.g. 203.0.113.10) must NOT be classified as CLEAN
      nonRoutable = true;
      sourceResults.push({
        source: "IPClassification",
        status: "ANALYZED",
        checked_at: now(),
        indicator: normalized,
        indicator_type: "ip",
        finding: null,
        severity: null,
        raw_summary: {
          ip_category: ipClass.category,
          range_label: ipClass.label,
          routable: false,
          note: "Reserved for documentation/examples — not routable on the public internet and cannot be classified as CLEAN.",
        },
        technical_details: null,
        confidence: null,
        error: null,
      });
      evidence.push({
        evidence_type: "informational",
        source: "IPClassification",
        description: `${normalized} is a ${ipClass.label} address (non-routable documentation range — reputation cannot be classified as CLEAN)`,
        weight: 0,
        timestamp: now(),
      });
    } else if (!ipClass.routable) {
      throw new Error(`Private/reserved IP addresses cannot be analyzed (${ipClass.label})`);
    } else {
      const [vtRes, abuseRes] = await Promise.allSettled([
        analyzeWithVirusTotal(normalized, "ip", process.env.VIRUSTOTAL_API_KEY),
        analyzeWithAbuseIPDB(normalized, process.env.ABUSEIPDB_API_KEY),
      ]);

      for (const r of [vtRes, abuseRes]) {
        if (r.status === "fulfilled") {
          sourceResults.push(r.value);
          evidence.push(...integrationToEvidence(r.value));
        }
      }
    }

  } else if (type === "email_message") {
    emailAuth = parseEmailHeaders(normalized);

    // -----------------------------------------------------------------------
    // Authentication headers (SPF, DKIM, DMARC) — evaluated separately.
    // PASS is informational only (attackers can pass auth on lookalike domains).
    // FAIL/SOFTFAIL add suspicious evidence. NONE/UNKNOWN are noted cleanly.
    // -----------------------------------------------------------------------
    if (emailAuth.spf === "PASS") {
      evidence.push({ evidence_type: "informational", source: "EmailHeaders", description: "SPF check: PASS (sender authorised by domain; does not guarantee message legitimacy)", weight: 0, timestamp: now() });
    } else if (emailAuth.spf === "FAIL" || emailAuth.spf === "SOFTFAIL") {
      evidence.push({ evidence_type: "suspicious", source: "EmailHeaders", description: `SPF check: ${emailAuth.spf} — sender IP may not be authorised for ${emailAuth.from_domain ?? "this domain"}`, weight: W.SPF_FAIL_WEIGHT, timestamp: now() });
    } else if (emailAuth.spf === "NONE" || emailAuth.spf === "UNKNOWN") {
      evidence.push({ evidence_type: "informational", source: "EmailHeaders", description: `SPF status: ${emailAuth.spf} (no verified SPF authentication result in headers)`, weight: 0, timestamp: now() });
    }

    if (emailAuth.dkim === "PASS") {
      evidence.push({ evidence_type: "informational", source: "EmailHeaders", description: "DKIM signature: PASS (cryptographic signature verified; does not guarantee safety)", weight: 0, timestamp: now() });
    } else if (emailAuth.dkim === "FAIL") {
      evidence.push({ evidence_type: "suspicious", source: "EmailHeaders", description: "DKIM signature: FAIL — message integrity failed verification or may be spoofed", weight: W.DKIM_FAIL_WEIGHT, timestamp: now() });
    } else if (emailAuth.dkim === "NONE" || emailAuth.dkim === "UNKNOWN") {
      evidence.push({ evidence_type: "informational", source: "EmailHeaders", description: `DKIM status: ${emailAuth.dkim}${emailAuth.dkim_signature_present ? " (DKIM-Signature header present, verification result missing)" : " (no DKIM verification result in headers)"}`, weight: 0, timestamp: now() });
    }

    if (emailAuth.dmarc === "PASS") {
      evidence.push({ evidence_type: "informational", source: "EmailHeaders", description: "DMARC policy: PASS (alignment policy satisfied; does not guarantee safety)", weight: 0, timestamp: now() });
    } else if (emailAuth.dmarc === "FAIL") {
      evidence.push({ evidence_type: "suspicious", source: "EmailHeaders", description: "DMARC policy: FAIL — message failed domain alignment policy", weight: W.DMARC_FAIL_WEIGHT, timestamp: now() });
    } else if (emailAuth.dmarc === "NONE" || emailAuth.dmarc === "UNKNOWN") {
      evidence.push({ evidence_type: "informational", source: "EmailHeaders", description: `DMARC status: ${emailAuth.dmarc} (no DMARC verification result in headers)`, weight: 0, timestamp: now() });
    }

    if (emailAuth.reply_to_mismatch) {
      evidence.push({ evidence_type: "suspicious", source: "EmailHeaders", description: `Reply-To domain (${emailAuth.reply_to_domain}) differs from From domain (${emailAuth.from_domain})`, weight: W.REPLY_TO_MISMATCH_WEIGHT, timestamp: now() });
    }

    sourceResults.push({
      source: "EmailHeaders",
      status: "ANALYZED",
      checked_at: now(),
      indicator: emailAuth.from_domain ?? "email",
      indicator_type: "email_message",
      finding:
        emailAuth.spf === "FAIL" ||
        emailAuth.spf === "SOFTFAIL" ||
        emailAuth.dkim === "FAIL" ||
        emailAuth.dmarc === "FAIL" ||
        emailAuth.reply_to_mismatch
          ? "suspicious"
          : null,
      severity:
        emailAuth.spf === "FAIL" || emailAuth.dkim === "FAIL" || emailAuth.dmarc === "FAIL"
          ? "low"
          : "none",
      raw_summary: {
        spf: emailAuth.spf,
        dkim: emailAuth.dkim,
        dmarc: emailAuth.dmarc,
        dkim_signature_present: emailAuth.dkim_signature_present,
        reply_to_mismatch: emailAuth.reply_to_mismatch,
        from_domain: emailAuth.from_domain,
        reply_to_domain: emailAuth.reply_to_domain,
        sender_ip: emailAuth.sender_ip,
      },
      technical_details: null,
      confidence: null,
      error: null,
    });

    // -----------------------------------------------------------------------
    // Email Subject & Body Content Analysis (explicit source result)
    // -----------------------------------------------------------------------
    const sig = emailAuth.phishing_signals;
    const hasSuspiciousContent =
      sig.urgency_count > 0 ||
      sig.credential_request ||
      sig.otp_request ||
      sig.suspicious_payment ||
      sig.account_threat ||
      sig.social_engineering ||
      sig.suspicious_instruction ||
      sig.attachment_references.length > 0;

    if (sig.urgency_count > 0) {
      const w = Math.min(sig.urgency_count * 5, 15);
      evidence.push({ evidence_type: "suspicious", source: "ContentAnalysis", description: `${sig.urgency_count} urgency pattern(s) detected in email subject/body`, weight: w, timestamp: now() });
    }
    if (sig.credential_request) {
      evidence.push({ evidence_type: "suspicious", source: "ContentAnalysis", description: "Email requests credentials, password, or account verification", weight: 15, timestamp: now() });
    }
    if (sig.otp_request) {
      evidence.push({ evidence_type: "suspicious", source: "ContentAnalysis", description: "Email requests a one-time password (OTP) or verification code", weight: 15, timestamp: now() });
    }
    if (sig.suspicious_payment) {
      evidence.push({ evidence_type: "suspicious", source: "ContentAnalysis", description: "Email contains suspicious payment or financial transfer request", weight: 12, timestamp: now() });
    }
    if (sig.account_threat) {
      evidence.push({ evidence_type: "suspicious", source: "ContentAnalysis", description: "Email threatens account suspension or security incident", weight: 10, timestamp: now() });
    }
    if (sig.social_engineering) {
      evidence.push({ evidence_type: "suspicious", source: "ContentAnalysis", description: "Email contains social engineering lure (prize/reward, executive impersonation, or attachment pretext)", weight: 12, timestamp: now() });
    }
    if (sig.suspicious_instruction) {
      evidence.push({ evidence_type: "suspicious", source: "ContentAnalysis", description: "Email contains suspicious instructions (keep secret, do not reply, etc.)", weight: 8, timestamp: now() });
    }
    if (sig.attachment_references.length > 0) {
      evidence.push({ evidence_type: "suspicious", source: "ContentAnalysis", description: `Suspicious attachment reference(s) detected: ${sig.attachment_references.slice(0, 4).join(", ")}`, weight: 12, timestamp: now() });
    }
    if (sig.impersonation_brands.length > 0) {
      evidence.push({ evidence_type: "informational", source: "ContentAnalysis", description: `Email mentions known brand(s): ${sig.impersonation_brands.slice(0, 5).join(", ")} — verify sender carefully`, weight: 0, timestamp: now() });
    }

    sourceResults.push({
      source: "ContentAnalysis",
      status: "ANALYZED",
      checked_at: now(),
      indicator: emailAuth.subject ?? "[Email Body]",
      indicator_type: "email_message",
      finding: hasSuspiciousContent ? "suspicious" : null,
      severity: hasSuspiciousContent ? "low" : "none",
      raw_summary: {
        subject_analyzed: Boolean(emailAuth.subject),
        urgency_count: sig.urgency_count,
        credential_request: sig.credential_request,
        otp_request: sig.otp_request,
        suspicious_payment: sig.suspicious_payment,
        account_threat: sig.account_threat,
        social_engineering: sig.social_engineering,
        suspicious_instruction: sig.suspicious_instruction,
        attachment_references: sig.attachment_references,
        impersonation_brands: sig.impersonation_brands,
        suspicious_urls_count: emailAuth.suspicious_urls.length,
        total_signals: sig.total_signals,
      },
      technical_details: null,
      confidence: null,
      error: null,
    });

    // Lexical URL patterns on extracted email URLs
    if (emailAuth.suspicious_urls.length > 0) {
      const urlIndicatorList = emailAuth.suspicious_urls.flatMap((u) =>
        u.indicators.map((ind) => `${u.url}: ${ind}`)
      );
      sourceResults.push({
        source: "URLPatterns",
        status: "ANALYZED",
        checked_at: now(),
        indicator: `${emailAuth.suspicious_urls.length} URL(s)`,
        indicator_type: "url",
        finding: "suspicious",
        severity: "low",
        raw_summary: { indicators: urlIndicatorList.slice(0, 8) },
        technical_details: null,
        confidence: 55,
        error: null,
      });
      for (const item of urlIndicatorList.slice(0, 5)) {
        evidence.push({
          evidence_type: "suspicious",
          source: "URLPatterns",
          description: item,
          weight: 12,
          timestamp: now(),
        });
      }
    }

    // Check sender domain reputation, DNS records, sender IP AbuseIPDB, and body URLs in parallel
    const PUBLIC_WEBMAIL_DOMAINS = new Set([
      "gmail.com", "googlemail.com", "yahoo.com", "ymail.com",
      "outlook.com", "hotmail.com", "live.com", "msn.com",
      "icloud.com", "me.com", "aol.com", "proton.me", "protonmail.com",
    ]);

    const dnsTask = emailAuth.from_domain
      ? analyzeDns(emailAuth.from_domain).catch(() => null)
      : Promise.resolve(null);

    const senderDomainVtTask: Promise<IntegrationResult | null> = emailAuth.from_domain
      ? analyzeWithVirusTotal(emailAuth.from_domain, "domain", process.env.VIRUSTOTAL_API_KEY)
          .catch((err) => errorResult("VirusTotal", emailAuth!.from_domain!, "domain", "ERROR", String(err)))
      : Promise.resolve(null);

    const senderIpTask: Promise<IntegrationResult | null> =
      emailAuth.sender_ip && !isPrivateIP(emailAuth.sender_ip)
        ? analyzeWithAbuseIPDB(emailAuth.sender_ip, process.env.ABUSEIPDB_API_KEY)
            .catch((err) => errorResult("AbuseIPDB", emailAuth!.sender_ip!, "ip", "ERROR", String(err)))
        : Promise.resolve(null);

    const urlsToCheck = emailAuth.extracted_urls.slice(0, 3);
    const urlThreatTask: Promise<Array<{ url: string; unreachable: boolean; results: IntegrationResult[] }>> =
      Promise.allSettled(
        urlsToCheck.map(async (url) => {
          const ssrfCheck = await validateUrlForFetching(url);
          const dnsFailedOnly = !ssrfCheck.safe && ssrfCheck.reason.startsWith("Cannot resolve hostname:");
          if (!ssrfCheck.safe && !dnsFailedOnly) {
            return { url, unreachable: true, results: [] };
          }
          const checks = await Promise.allSettled([
            analyzeWithVirusTotal(url, "url", process.env.VIRUSTOTAL_API_KEY),
            analyzeWithGSB(url, process.env.GOOGLE_SAFE_BROWSING_API_KEY),
            analyzeWithURLhaus(url, process.env.URLHAUS_AUTH_KEY),
          ]);
          return {
            url,
            unreachable: dnsFailedOnly,
            results: checks
              .filter((r): r is PromiseFulfilledResult<IntegrationResult> => r.status === "fulfilled")
              .map((r) => r.value),
          };
        })
      ).then((settled) =>
        settled
          .filter((r): r is PromiseFulfilledResult<{ url: string; unreachable: boolean; results: IntegrationResult[] }> => r.status === "fulfilled")
          .map((r) => r.value)
      );

    const [dnsResolved, domainVtRes, abuseRes, urlGroups] = await Promise.all([
      dnsTask,
      senderDomainVtTask,
      senderIpTask,
      urlThreatTask,
    ]);

    dnsResult = dnsResolved;
    let senderDomainUnreachable = false;

    if (emailAuth.from_domain && dnsResult) {
      const domainResolved = dnsResult.resolved_ips.length > 0 || dnsResult.mx_records.length > 0 || dnsResult.cname_records.length > 0;
      if (!domainResolved) {
        senderDomainUnreachable = true;
        sourceResults.push({
          source: "DNS",
          status: "ERROR",
          checked_at: now(),
          indicator: emailAuth.from_domain,
          indicator_type: "domain",
          finding: null,
          severity: null,
          raw_summary: { domain: emailAuth.from_domain, error: "Sender domain has no DNS A/MX records" },
          technical_details: null,
          confidence: null,
          error: `Sender domain (${emailAuth.from_domain}) failed DNS resolution`,
        });
        evidence.push({
          evidence_type: "informational",
          source: "DNS",
          description: `Sender domain ${emailAuth.from_domain} failed DNS resolution (no A/MX records — cannot verify domain)`,
          weight: 0,
          timestamp: now(),
        });
      } else {
        sourceResults.push({
          source: "DNS",
          status: "ANALYZED",
          checked_at: now(),
          indicator: emailAuth.from_domain,
          indicator_type: "domain",
          finding: null,
          severity: null,
          raw_summary: {
            domain: emailAuth.from_domain,
            mx_records: dnsResult.mx_records,
            has_spf_record: Boolean(dnsResult.spf_record),
            has_dmarc_record: Boolean(dnsResult.dmarc_record),
            note: "DNS records reflect domain configuration only — they do not confirm SPF/DKIM/DMARC passed for this message.",
          },
          technical_details: null,
          confidence: null,
          error: null,
        });
      }
    }

    if (domainVtRes) {
      sourceResults.push(domainVtRes);
      if (emailAuth.from_domain && PUBLIC_WEBMAIL_DOMAINS.has(emailAuth.from_domain)) {
        evidence.push({
          evidence_type: "informational",
          source: "EmailHeaders",
          description: `Sender domain (${emailAuth.from_domain}) is a public webmail provider — domain reputation reflects the provider, not the individual sender`,
          weight: 0,
          timestamp: now(),
        });
      }
      evidence.push(...integrationToEvidence(domainVtRes, { suppressBenign: senderDomainUnreachable }));
    }

    if (abuseRes) {
      sourceResults.push(abuseRes);
      evidence.push(...integrationToEvidence(abuseRes));
    }

    for (const group of urlGroups) {
      for (const intResult of group.results) {
        sourceResults.push(intResult);
        evidence.push(...integrationToEvidence(intResult, { suppressBenign: group.unreachable }));
      }
    }
  } // end email_message block

  const { items: uniqueEvidence } = deduplicateEvidence(evidence);

  // Source quality counts (separate local checks from real external threat-intel hits)
  const EXTERNAL_TI_SOURCES = new Set(["VirusTotal", "AbuseIPDB", "Google Safe Browsing", "URLhaus"]);
  const successfulSources = sourceResults.filter(
    (r) => r.status === "ANALYZED" || r.status === "NO_MATCH" || r.status === "NOT_LISTED"
  ).length;
  const externalTiSuccess = sourceResults.filter(
    (r) =>
      EXTERNAL_TI_SOURCES.has(r.source) &&
      (r.status === "ANALYZED" || r.status === "NO_MATCH" || r.status === "NOT_LISTED") &&
      r.finding !== "not_found"
  ).length;
  const failedSources = sourceResults.filter((r) =>
    ["ERROR", "API_ERROR", "TIMEOUT", "RATE_LIMITED", "INVALID_KEY", "NOT_CONFIGURED"].includes(r.status)
  ).length;
  const unknownSources = sourceResults.filter((r) => r.finding === "not_found").length;

  const score = calculateScore(uniqueEvidence, successfulSources, {
    totalQueried: sourceResults.length,
    failedSources,
    unknownSources,
    nonRoutable: nonRoutable || unreachableUrl,
    externalTiSuccess,
  });

  return {
    evidence: uniqueEvidence,
    sourceResults,
    score,
    dnsResult,
    tlsResult,
    redirectResult,
    emailAuth,
    nonRoutable,
    unreachableUrl,
  };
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

  let body: { indicator?: string; save_history?: boolean };
  try {
    body = await req.json() as { indicator?: string; save_history?: boolean };
  } catch {
    return NextResponse.json({ error: "Invalid JSON body", code: "INVALID_INPUT" }, { status: 400 });
  }
  const saveHistory = body.save_history !== false;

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
    const {
      evidence, sourceResults, score, dnsResult, tlsResult, redirectResult, emailAuth,
      nonRoutable, unreachableUrl,
    } = await runAnalysis(classified.type, indicator, classified.normalized);

    const serializedEmailAuth = emailAuth
      ? {
          spf: emailAuth.spf,
          dkim: emailAuth.dkim,
          dmarc: emailAuth.dmarc,
          dkim_signature_present: emailAuth.dkim_signature_present,
          from_domain: emailAuth.from_domain,
          reply_to_domain: emailAuth.reply_to_domain,
          reply_to_mismatch: emailAuth.reply_to_mismatch,
          sender_ip: emailAuth.sender_ip,
          extracted_urls: emailAuth.extracted_urls ?? [],
          body_analysis: {
            subject: emailAuth.subject,
            urgency_count: emailAuth.phishing_signals.urgency_count,
            credential_request: emailAuth.phishing_signals.credential_request,
            otp_request: emailAuth.phishing_signals.otp_request,
            suspicious_payment: emailAuth.phishing_signals.suspicious_payment,
            account_threat: emailAuth.phishing_signals.account_threat,
            social_engineering: emailAuth.phishing_signals.social_engineering,
            suspicious_instruction: emailAuth.phishing_signals.suspicious_instruction,
            attachment_references: emailAuth.phishing_signals.attachment_references,
            impersonation_brands: emailAuth.phishing_signals.impersonation_brands,
            suspicious_urls: emailAuth.suspicious_urls,
            total_signals: emailAuth.phishing_signals.total_signals,
          },
        }
      : null;

    let analysisId: string;
    if (saveHistory) {
      await initDb();
      analysisId = await saveAnalysis({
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
        technical_details: {
          dns: dnsResult,
          tls: tlsResult,
          redirect_chain: redirectResult?.chain ?? [],
          email_auth: serializedEmailAuth,
          extracted_links: emailAuth?.extracted_urls ?? [],
        },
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
    } else {
      analysisId = `ephemeral-${uuidv4()}`;
    }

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
        breakdown: score.breakdown,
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
      email_auth: serializedEmailAuth,
      extracted_links: emailAuth?.extracted_urls ?? [],
      sources_checked: sourceResults.length,
      sources_available: score.successful_sources,
      analysis_note: nonRoutable
        ? "Non-routable documentation IP address — cannot be classified as CLEAN."
        : unreachableUrl
        ? "Domain failed DNS resolution (unreachable or non-existent) — missing threat matches are not treated as CLEAN."
        : score.insufficient_evidence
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
