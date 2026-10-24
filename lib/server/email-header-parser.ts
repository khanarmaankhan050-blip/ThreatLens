// Email header parser — parses raw email text (RFC 2822)
// Extracts authentication results, detects mismatches, extracts URLs from body
//
// Fixes applied:
//   #1 — Body parsing handles both CRLF (\r\n\r\n) and LF (\n\n) separators
//   #2 — HTML entities (&amp; etc.) decoded before URL extraction
//   #5 — Sender IP extraction supports both (ip) and [ip] bracket styles;
//         returns first non-private IP across all Received headers
//   #6 — Body phishing-heuristic analysis added (indicators, not verdicts)

export interface EmailAuthResult {
  spf: string | null;
  dkim: string | null;
  dmarc: string | null;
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
  phishing_signals: PhishingSignals;
}

export interface PhishingSignals {
  urgency_count: number;
  credential_request: boolean;
  suspicious_payment: boolean;
  account_threat: boolean;
  suspicious_instruction: boolean;
  impersonation_brands: string[];
  total_signals: number;
}

// ---------------------------------------------------------------------------
// Internal constants
// ---------------------------------------------------------------------------

// Fix #5 — matches both (192.168.1.1) and [192.168.1.1]
const IP_IN_RECEIVED = /[(\[](\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})[)\]]/g;

// Broad URL extraction (HTML-encoded chars handled after extraction)
const URL_REGEX = /https?:\/\/[^\s<>"')\]]+/gi;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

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
    (a === 169 && b === 254) // link-local
  );
}

/**
 * Fix #2 — Decode HTML entities so &amp; → & before URL lookup.
 * Applied to every extracted URL before it is returned.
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
  // Capture the header value including RFC 2822 folded continuation lines.
  // Continuation lines start with a tab or space character.
  // Pattern: header name + first-line value + any number of (CRLF/LF + whitespace + more value)
  const regex = new RegExp(
    `^${headerName}:[ \\t]*((?:[^\\r\\n]|\\r?\\n[ \\t]+)*)`,
    "im"
  );
  const match = raw.match(regex);
  if (!match) return null;
  // Unfold: replace line-ending + leading whitespace with a single space
  return match[1].replace(/\r?\n[ \t]+/g, " ").trim();
}

function parseAuthResults(authHeader: string): {
  spf: string | null;
  dkim: string | null;
  dmarc: string | null;
} {
  const spfMatch  = authHeader.match(/spf=(\w+)/i);
  const dkimMatch = authHeader.match(/dkim=(\w+)/i);
  const dmarcMatch = authHeader.match(/dmarc=(\w+)/i);
  return {
    spf:  spfMatch  ? spfMatch[1].toUpperCase()  : null,
    dkim: dkimMatch ? dkimMatch[1].toUpperCase() : null,
    dmarc: dmarcMatch ? dmarcMatch[1].toUpperCase() : null,
  };
}

/**
 * Fix #5 — Scan all Received headers for the first non-private external IP.
 * Supports both (ip) and [ip] bracket formats.
 * Falls back to the first private IP if no external is found.
 */
function extractSenderIpFromReceived(receivedHeaders: string[]): string | null {
  // Oldest Received header = bottom of list (RFC 2822 order: newest first)
  const orderedHeaders = [...receivedHeaders].reverse();
  let firstPrivateFound: string | null = null;

  for (const header of orderedHeaders) {
    const matches = [...header.matchAll(IP_IN_RECEIVED)];
    for (const m of matches) {
      const ip = m[1];
      if (!isPrivateIPAddress(ip)) return ip; // external IP — return immediately
      if (!firstPrivateFound) firstPrivateFound = ip;
    }
  }
  // If only private IPs found (internal relay chain), return first one
  return firstPrivateFound;
}

// ---------------------------------------------------------------------------
// Fix #6 — Phishing body heuristics
// Evidence is signal-based: multiple indicators combine; no single keyword = MALICIOUS
// ---------------------------------------------------------------------------

const URGENCY_PATTERNS = [
  /your account (will be|has been|is) (suspended|disabled|terminated|blocked|closed)/i,
  /act (now|immediately|urgently)/i,
  /within \d+\s*(hour|day|minute)/i,
  /immediate (action|response|attention) (required|needed)/i,
  /(limited|running out of) time/i,
  /last (chance|warning|notice)/i,
  /action required/i,
  /urgent.{0,20}(notice|message|update|request)/i,
];

const CREDENTIAL_PATTERNS = [
  /enter your (password|pin|credential|passphrase)/i,
  /(verify|confirm|update|validate) your (account|identity|email|password|information)/i,
  /log ?in to (verify|confirm|secure|restore)/i,
  /reset your password/i,
  /your (password|credentials?) (ha[sd]|have) (expired|been compromised)/i,
  /click (here|below) to (verify|confirm|login|sign in)/i,
];

const PAYMENT_PATTERNS = [
  /(payment|invoice|billing) (overdue|past due|required|failed|declined)/i,
  /unpaid (balance|invoice|amount)/i,
  /bank (account|transfer|wire)/i,
  /wire (transfer|funds?|\$\d)/i,              // e.g. "wire $50,000"
  /send (money|funds|\$|bitcoin|crypto|eth)/i,
  /(gift card|itunes|amazon|steam).{0,30}(send|buy|purchase)/i,
  /(transfer|send).{0,20}(urgently|immediately|right away)/i,
];

const ACCOUNT_THREAT_PATTERNS = [
  /account (will be|has been|is) (suspended|deleted|terminated|restricted)/i,
  /unusual (activity|sign.?in|login|access)/i,
  /unauthori[sz]ed (access|login|activity)/i,
  /security (alert|warning|breach|incident)/i,
  /your account (security|safety)/i,
];

const SUSPICIOUS_INSTRUCTION_PATTERNS = [
  /do not (share|forward|show|tell)/i,
  /keep this (confidential|secret|private)/i,
  /do not (reply to this email|contact)/i,
  /(reply|respond) (only|directly) to (me|this email)/i,
  /delete this (email|message) after/i,
];

// Major brands that phishing emails commonly impersonate
const IMPERSONATION_BRANDS = [
  "paypal", "amazon", "apple", "microsoft", "google", "facebook", "instagram",
  "netflix", "bank of america", "chase", "wells fargo", "hsbc", "barclays",
  "citibank", "irs", "hmrc", "usps", "fedex", "dhl", "dropbox", "linkedin",
  "twitter", "whatsapp", "telegram", "coinbase", "binance", "metamask",
];

export function analyzeBodyForPhishing(body: string): PhishingSignals {
  const lower = body.toLowerCase();

  const urgency_count = URGENCY_PATTERNS.filter((p) => p.test(body)).length;
  const credential_request = CREDENTIAL_PATTERNS.some((p) => p.test(body));
  const suspicious_payment = PAYMENT_PATTERNS.some((p) => p.test(body));
  const account_threat = ACCOUNT_THREAT_PATTERNS.some((p) => p.test(body));
  const suspicious_instruction = SUSPICIOUS_INSTRUCTION_PATTERNS.some((p) => p.test(body));

  const impersonation_brands = IMPERSONATION_BRANDS.filter((brand) =>
    lower.includes(brand)
  );

  const total_signals =
    Math.min(urgency_count, 3) +
    (credential_request ? 2 : 0) +
    (suspicious_payment ? 2 : 0) +
    (account_threat ? 1 : 0) +
    (suspicious_instruction ? 1 : 0) +
    Math.min(impersonation_brands.length, 2);

  return {
    urgency_count,
    credential_request,
    suspicious_payment,
    account_threat,
    suspicious_instruction,
    impersonation_brands,
    total_signals,
  };
}

// ---------------------------------------------------------------------------
// Main parser
// ---------------------------------------------------------------------------

/**
 * Fix #1 — Correctly split headers from body for both CRLF and LF emails.
 * Also handles body-only input (no RFC 2822 headers present).
 */
export function parseEmailHeaders(rawEmail: string): EmailAuthResult {
  // Find the blank-line separator between headers and body.
  // RFC 2822 uses \r\n\r\n; many clients use \n\n.
  // We capture the full match so we know exactly how many chars to skip.
  const sepMatch = rawEmail.match(/\r?\n\r?\n/);

  let headerSection: string;
  let bodySection: string;

  if (sepMatch && sepMatch.index !== undefined) {
    headerSection = rawEmail.slice(0, sepMatch.index);
    // Skip past the full separator (may be 2 or 4 bytes)
    bodySection = rawEmail.slice(sepMatch.index + sepMatch[0].length);
  } else {
    // No blank-line separator found — treat entire input as body
    // (user pasted just the email body without headers)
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

  // Parse Authentication-Results header
  const authHeader   = parseHeaderValue(headerSection, "Authentication-Results");
  const authParsed   = authHeader
    ? parseAuthResults(authHeader)
    : { spf: null, dkim: null, dmarc: null };

  let spf  = authParsed.spf;
  let dkim = authParsed.dkim;
  let dmarc = authParsed.dmarc;

  // Fallback: Received-SPF header
  if (!spf) {
    const spfHeader = parseHeaderValue(headerSection, "Received-SPF");
    if (spfHeader) {
      const match = spfHeader.match(/^(\w+)/);
      spf = match ? match[1].toUpperCase() : null;
    }
  }

  const fromHeader    = parseHeaderValue(headerSection, "From");
  const replyToHeader = parseHeaderValue(headerSection, "Reply-To");
  const returnPath    = parseHeaderValue(headerSection, "Return-Path");
  const messageId     = parseHeaderValue(headerSection, "Message-ID");
  const date          = parseHeaderValue(headerSection, "Date");
  const subject       = parseHeaderValue(headerSection, "Subject");

  const fromDomain    = fromHeader    ? extractDomain(fromHeader)    : null;
  const replyToDomain = replyToHeader ? extractDomain(replyToHeader) : null;

  const replyToMismatch =
    fromDomain !== null &&
    replyToDomain !== null &&
    fromDomain !== replyToDomain;

  const senderIp = extractSenderIpFromReceived(receivedHeaders);

  // Fix #2 — Extract URLs from the decoded body (handle HTML-encoded links)
  const decodedBody = decodeHtmlEntities(bodySection);
  const rawUrls = [...(decodedBody.match(URL_REGEX) ?? [])];
  // Normalize + deduplicate; skip obviously malformed
  const uniqueUrls = [...new Set(
    rawUrls.map((u) => {
      try { return new URL(u).toString(); } catch { return null; }
    }).filter((u): u is string => u !== null)
  )].slice(0, 20);

  // Fix #6 — Phishing heuristics on body text
  const phishing_signals = analyzeBodyForPhishing(bodySection);

  return {
    spf,
    dkim,
    dmarc,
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
