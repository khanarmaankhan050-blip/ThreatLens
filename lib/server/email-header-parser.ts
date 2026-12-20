// Email header & body parser — parses raw email text (RFC 2822)
// Extracts SPF/DKIM/DMARC authentication results separately (PASS, FAIL, NONE, UNKNOWN),
// detects Reply-To mismatches, extracts public sender IPs, URLs, attachment references,
// and analyzes both Subject and Body for phishing / social-engineering signals.

import { analyzeUrlPatterns } from "./url-analyzer";

export type AuthCheckStatus =
  | "PASS"
  | "FAIL"
  | "SOFTFAIL"
  | "NEUTRAL"
  | "NONE"
  | "TEMPERROR"
  | "PERMERROR"
  | "UNKNOWN";

export interface EmailAuthResult {
  spf: AuthCheckStatus;
  dkim: AuthCheckStatus;
  dmarc: AuthCheckStatus;
  dkim_signature_present: boolean;
  from_header: string | null;
  from_domain: string | null;
  reply_to_header: string | null;
  reply_to_domain: string | null;
  return_path: string | null;
  message_id: string | null;
  date: string | null;
  subject: string | null;
  sender_ip: string | null;
  received_headers: string[];
  reply_to_mismatch: boolean;
  extracted_urls: string[];
  suspicious_urls: Array<{ url: string; indicators: string[] }>;
  phishing_signals: PhishingSignals;
}

export interface PhishingSignals {
  urgency_count: number;
  credential_request: boolean;
  otp_request: boolean;
  suspicious_payment: boolean;
  account_threat: boolean;
  social_engineering: boolean;
  suspicious_instruction: boolean;
  attachment_references: string[];
  impersonation_brands: string[];
  total_signals: number;
}

// ---------------------------------------------------------------------------
// Internal constants
// ---------------------------------------------------------------------------

// Matches both (192.168.1.1) and [192.168.1.1]
const IP_IN_RECEIVED = /[(\[](\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})[)\]]/g;

// Broad URL extraction (HTML-encoded chars handled after extraction)
const URL_REGEX = /https?:\/\/[^\s<>"')\]]+/gi;

/** Simple private-IP check (no import from ssrf-guard to avoid coupling) */
export function isPrivateIPAddress(ip: string): boolean {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((p) => isNaN(p) || p < 0 || p > 255)) return true;
  const [a, b] = parts;
  return (
    a === 10 ||
    a === 127 ||
    a === 0 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 169 && b === 254)
  );
}

/**
 * Decode HTML entities so &amp; -> & before URL lookup.
 */
export function decodeHtmlEntities(str: string): string {
  return str
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, "\"")
    .replace(/&#x([0-9A-Fa-f]+);/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
    .replace(/&#(\d+);/gi, (_, dec) => String.fromCharCode(parseInt(dec, 10)));
}

function extractDomain(address: string): string | null {
  const match = address.match(/@([a-z0-9.-]+\.[a-z]{2,})/i);
  return match ? match[1].toLowerCase() : null;
}

function parseHeaderValue(raw: string, headerName: string): string | null {
  const regex = new RegExp(
    `^${headerName}:[ \\t]*((?:[^\\r\\n]|\\r?\\n[ \\t]+)*)`,
    "im"
  );
  const match = raw.match(regex);
  if (!match) return null;
  return match[1].replace(/\r?\n[ \t]+/g, " ").trim();
}

function normalizeAuthStatus(rawValue: string | undefined): AuthCheckStatus {
  if (!rawValue) return "UNKNOWN";
  const upper = rawValue.toUpperCase();
  switch (upper) {
    case "PASS":
    case "FAIL":
    case "SOFTFAIL":
    case "NEUTRAL":
    case "NONE":
    case "TEMPERROR":
    case "PERMERROR":
      return upper;
    default:
      return "UNKNOWN";
  }
}

function parseAuthResults(authHeader: string): {
  spf: AuthCheckStatus;
  dkim: AuthCheckStatus;
  dmarc: AuthCheckStatus;
} {
  const spfMatch = authHeader.match(/\bspf=(\w+)/i);
  const dkimMatch = authHeader.match(/\bdkim=(\w+)/i);
  const dmarcMatch = authHeader.match(/\bdmarc=(\w+)/i);
  return {
    spf: normalizeAuthStatus(spfMatch?.[1]),
    dkim: normalizeAuthStatus(dkimMatch?.[1]),
    dmarc: normalizeAuthStatus(dmarcMatch?.[1]),
  };
}

/**
 * Scan all Received headers for the first non-private external IP.
 * Supports both (ip) and [ip] bracket formats.
 */
function extractSenderIpFromReceived(receivedHeaders: string[]): string | null {
  const orderedHeaders = [...receivedHeaders].reverse();
  let firstPrivateFound: string | null = null;

  for (const header of orderedHeaders) {
    const matches = [...header.matchAll(IP_IN_RECEIVED)];
    for (const m of matches) {
      const ip = m[1];
      if (!isPrivateIPAddress(ip)) return ip;
      if (!firstPrivateFound) firstPrivateFound = ip;
    }
  }
  return firstPrivateFound;
}

// ---------------------------------------------------------------------------
// Phishing & Social Engineering Body/Subject Heuristics
// ---------------------------------------------------------------------------

const URGENCY_PATTERNS = [
  /act (now|immediately|urgently)/i,
  /within \d+\s*(hour|day|minute)/i,
  /immediate (action|response|attention) (required|needed)/i,
  /(limited|running out of) time/i,
  /last (chance|warning|notice)/i,
  /action required/i,
  /urgent.{0,20}(notice|message|update|request)/i,
  /\burgent\b/i,
];

const OTP_PATTERNS = [
  /\b(otp|one[- ]time[- ](?:password|passcode|code)|2fa code|mfa code|verification code|security code)\b/i,
  /(enter|share|provide|send|reply with|confirm).{0,25}(otp|one[- ]time|verification code|security code|6[- ]digit)/i,
];

const CREDENTIAL_PATTERNS = [
  /enter your (password|pin|credential|passphrase)/i,
  /(verify|confirm|update|validate) your (account|identity|email|password|information|login)/i,
  /log ?in to (verify|confirm|secure|restore)/i,
  /reset your password/i,
  /your (password|credentials?) (ha[sd]|have) (expired|been compromised)/i,
  /click (here|below) to (verify|confirm|login|sign in)/i,
  /(provide|send|share|confirm) your (password|pin|login credentials)/i,
];

const PAYMENT_PATTERNS = [
  /(payment|invoice|billing) (overdue|past due|required|failed|declined)/i,
  /unpaid (balance|invoice|amount)/i,
  /bank (account|transfer|wire)/i,
  /wire (transfer|funds?|\$\d)/i,
  /send (money|funds|\$|bitcoin|crypto|eth)/i,
  /(gift card|itunes|amazon|steam).{0,30}(send|buy|purchase)/i,
  /(transfer|send).{0,20}(urgently|immediately|right away)/i,
];

const ACCOUNT_THREAT_PATTERNS = [
  /account (will be|has been|is) (suspended|deleted|terminated|restricted|closed|locked)/i,
  /unusual (activity|sign.?in|login|access)/i,
  /unauthori[sz]ed (access|login|activity)/i,
  /security (alert|warning|breach|incident)/i,
  /your account (security|safety)/i,
];

const SOCIAL_ENGINEERING_PATTERNS = [
  /(congratulations|you have won|winner of|claim your (prize|reward|bonus|refund))/i,
  /(inheritance|lottery|unclaimed funds|tax refund pending)/i,
  /(ceo|executive|director|hr department).{0,35}(urgent|favor|task|confidential|gift card|wire)/i,
  /are you (available|at your desk) right now/i,
  /kindly review the attached (invoice|remittance|statement)/i,
];

const SUSPICIOUS_INSTRUCTION_PATTERNS = [
  /do not (share|forward|show|tell)/i,
  /keep this (confidential|secret|private)/i,
  /do not (reply to this email|contact)/i,
  /(reply|respond) (only|directly) to (me|this email)/i,
  /delete this (email|message) after/i,
];

const RISKY_ATTACHMENT_REGEX =
  /\b[\w.-]+\.(?:exe|scr|bat|cmd|vbs|vbe|js|jse|ps1|hta|iso|img|jar|msi|zip|rar|7z|xlsm|docm|pptm|html?)\b/gi;

const ATTACHMENT_HEADER_REGEX = /^Content-(?:Disposition|Type):.*filename=["']?([^"'\r\n;]+)/gim;

const IMPERSONATION_BRANDS = [
  "paypal", "amazon", "apple", "microsoft", "google", "facebook", "instagram",
  "netflix", "bank of america", "chase", "wells fargo", "hsbc", "barclays",
  "citibank", "irs", "hmrc", "usps", "fedex", "dhl", "dropbox", "linkedin",
  "twitter", "whatsapp", "telegram", "coinbase", "binance", "metamask",
];

function detectAttachmentReferences(rawText: string, headerSection: string): string[] {
  const refs = new Set<string>();
  const bodyMatches = rawText.match(RISKY_ATTACHMENT_REGEX) ?? [];
  for (const m of bodyMatches) {
    // Skip URLs or common web page paths like index.html if part of https://...
    const idx = rawText.indexOf(m);
    const before = idx >= 8 ? rawText.slice(Math.max(0, idx - 40), idx) : rawText.slice(0, idx);
    if (/https?:\/\/\S*$/i.test(before)) continue;
    refs.add(m);
  }
  let hm: RegExpExecArray | null;
  while ((hm = ATTACHMENT_HEADER_REGEX.exec(headerSection)) !== null) {
    if (hm[1]) refs.add(hm[1].trim());
  }
  return [...refs].slice(0, 10);
}

export function analyzeBodyForPhishing(
  body: string,
  subject: string | null = null,
  headerSection = ""
): PhishingSignals {
  const combined = subject ? `${subject}\n${body}` : body;
  const lower = combined.toLowerCase();

  const urgency_count = URGENCY_PATTERNS.filter((p) => p.test(combined)).length;
  const otp_request = OTP_PATTERNS.some((p) => p.test(combined));
  const credential_request = CREDENTIAL_PATTERNS.some((p) => p.test(combined));
  const suspicious_payment = PAYMENT_PATTERNS.some((p) => p.test(combined));
  const account_threat = ACCOUNT_THREAT_PATTERNS.some((p) => p.test(combined));
  const social_engineering = SOCIAL_ENGINEERING_PATTERNS.some((p) => p.test(combined));
  const suspicious_instruction = SUSPICIOUS_INSTRUCTION_PATTERNS.some((p) => p.test(combined));
  const attachment_references = detectAttachmentReferences(combined, headerSection);

  const impersonation_brands = IMPERSONATION_BRANDS.filter((brand) =>
    lower.includes(brand)
  );

  const total_signals =
    Math.min(urgency_count, 3) +
    (credential_request ? 2 : 0) +
    (otp_request ? 2 : 0) +
    (suspicious_payment ? 2 : 0) +
    (account_threat ? 1 : 0) +
    (social_engineering ? 2 : 0) +
    (suspicious_instruction ? 1 : 0) +
    (attachment_references.length > 0 ? 2 : 0) +
    Math.min(impersonation_brands.length, 2);

  return {
    urgency_count,
    credential_request,
    otp_request,
    suspicious_payment,
    account_threat,
    social_engineering,
    suspicious_instruction,
    attachment_references,
    impersonation_brands,
    total_signals,
  };
}

// ---------------------------------------------------------------------------
// Main parser
// ---------------------------------------------------------------------------

export function parseEmailHeaders(rawEmail: string): EmailAuthResult {
  const sepMatch = rawEmail.match(/\r?\n\r?\n/);

  let headerSection: string;
  let bodySection: string;

  if (sepMatch && sepMatch.index !== undefined) {
    headerSection = rawEmail.slice(0, sepMatch.index);
    bodySection = rawEmail.slice(sepMatch.index + sepMatch[0].length);
  } else {
    headerSection = "";
    bodySection = rawEmail;
  }

  // Extract all Received headers
  const receivedHeaders: string[] = [];
  const receivedRegex = /^Received:\s*(.+?)(?=\n\S|\n\n|$)/gims;
  let m: RegExpExecArray | null;
  while ((m = receivedRegex.exec(headerSection)) !== null) {
    receivedHeaders.push(m[1].replace(/\r?\n\s+/g, " ").trim());
  }

  // Parse Authentication-Results / ARC-Authentication-Results
  const authHeader =
    parseHeaderValue(headerSection, "Authentication-Results") ??
    parseHeaderValue(headerSection, "ARC-Authentication-Results");
  const authParsed = authHeader
    ? parseAuthResults(authHeader)
    : { spf: "UNKNOWN" as AuthCheckStatus, dkim: "UNKNOWN" as AuthCheckStatus, dmarc: "UNKNOWN" as AuthCheckStatus };

  let spf: AuthCheckStatus = authParsed.spf;
  const dkim: AuthCheckStatus = authParsed.dkim;
  const dmarc: AuthCheckStatus = authParsed.dmarc;

  // Fallback: Received-SPF header (only if SPF still UNKNOWN)
  if (spf === "UNKNOWN") {
    const spfHeader = parseHeaderValue(headerSection, "Received-SPF");
    if (spfHeader) {
      const match = spfHeader.match(/^(\w+)/);
      spf = normalizeAuthStatus(match?.[1]);
    }
  }

  const dkimSignaturePresent = /^DKIM-Signature:/im.test(headerSection);

  const fromHeader = parseHeaderValue(headerSection, "From");
  const replyToHeader = parseHeaderValue(headerSection, "Reply-To");
  const returnPath = parseHeaderValue(headerSection, "Return-Path");
  const messageId = parseHeaderValue(headerSection, "Message-ID");
  const date = parseHeaderValue(headerSection, "Date");
  const subject = parseHeaderValue(headerSection, "Subject");

  const fromDomain = fromHeader ? extractDomain(fromHeader) : null;
  const replyToDomain = replyToHeader ? extractDomain(replyToHeader) : null;

  const replyToMismatch =
    fromDomain !== null &&
    replyToDomain !== null &&
    fromDomain !== replyToDomain;

  const senderIp = extractSenderIpFromReceived(receivedHeaders);

  // Extract URLs from decoded body and inspect lexical patterns
  const decodedBody = decodeHtmlEntities(bodySection);
  const rawUrls = [...(decodedBody.match(URL_REGEX) ?? [])];
  const uniqueUrls = [
    ...new Set(
      rawUrls
        .map((u) => {
          try {
            return new URL(u).toString();
          } catch {
            return null;
          }
        })
        .filter((u): u is string => u !== null)
    ),
  ].slice(0, 20);

  const suspiciousUrls = uniqueUrls
    .map((url) => ({ url, indicators: analyzeUrlPatterns(url).suspicious_indicators }))
    .filter((entry) => entry.indicators.length > 0);

  // Analyze both Subject and Body together
  const phishing_signals = analyzeBodyForPhishing(bodySection, subject, headerSection);

  return {
    spf,
    dkim,
    dmarc,
    dkim_signature_present: dkimSignaturePresent,
    from_header: fromHeader,
    from_domain: fromDomain,
    reply_to_header: replyToHeader,
    reply_to_domain: replyToDomain,
    return_path: returnPath,
    message_id: messageId,
    date,
    subject,
    sender_ip: senderIp,
    received_headers: receivedHeaders,
    reply_to_mismatch: replyToMismatch,
    extracted_urls: uniqueUrls,
    suspicious_urls: suspiciousUrls,
    phishing_signals,
  };
}

export function isEmailMessage(text: string): boolean {
  const indicators = [
    /^From:/im,
    /^To:/im,
    /^Received:/im,
    /^Authentication-Results:/im,
    /^Message-ID:/im,
    /^Subject:/im,
  ];
  const count = indicators.filter((re) => re.test(text)).length;
  return count >= 2;
}
