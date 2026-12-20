import { isIP } from "net";

export interface UrlPatternAnalysis {
  suspicious_indicators: string[];
  has_ip_host: boolean;
  has_userinfo_at: boolean;
  has_punycode: boolean;
  excessive_subdomains: boolean;
  suspicious_keywords: string[];
  insecure_http: boolean;
  unusual_port: boolean;
}

const SUSPICIOUS_URL_KEYWORDS = [
  "login",
  "signin",
  "sign-in",
  "verify",
  "password",
  "reset",
  "otp",
  "2fa",
  "webscr",
  "update-account",
  "confirm-account",
  "billing",
  "wallet",
  "auth",
];

const LOOKALIKE_BRAND_PATTERNS: Array<[RegExp, string]> = [
  [/rnicrosoft/i, "microsoft lookalike ('rnicrosoft')"],
  [/paypa[1l][^a-z]?|p[a@]ypal[-_.]?(?:verify|login|secure)/i, "PayPal phishing keyword pattern"],
  [/micros0ft|mircosoft/i, "Microsoft lookalike"],
  [/g00gle|goog1e/i, "Google lookalike"],
  [/app1e|apple[-_.]?(?:support|verify|id)/i, "Apple lookalike/phishing pattern"],
  [/amaz[0o]n[-_.]?(?:verify|billing|secure)/i, "Amazon phishing keyword pattern"],
];

/**
 * Inspects a URL lexically for controlled suspicious phishing/obfuscation patterns.
 * Produces suspicious indicators ONLY — never classifies a URL as malicious alone.
 */
export function analyzeUrlPatterns(rawUrl: string): UrlPatternAnalysis {
  const suspicious_indicators: string[] = [];
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return {
      suspicious_indicators: [],
      has_ip_host: false,
      has_userinfo_at: false,
      has_punycode: false,
      excessive_subdomains: false,
      suspicious_keywords: [],
      insecure_http: false,
      unusual_port: false,
    };
  }

  const hostname = parsed.hostname.toLowerCase();
  const has_ip_host = isIP(hostname.replace(/\[|\]/g, "")) !== 0;
  const has_userinfo_at = Boolean(parsed.username || parsed.password);
  const has_punycode = hostname.split(".").some((label) => label.startsWith("xn--"));
  const subdomainLabels = hostname.split(".").filter(Boolean);
  const excessive_subdomains = !has_ip_host && subdomainLabels.length >= 4;
  const insecure_http = parsed.protocol === "http:";
  const unusual_port = Boolean(parsed.port && parsed.port !== "80" && parsed.port !== "443");

  const fullPathAndQuery = `${hostname}${parsed.pathname}${parsed.search}`.toLowerCase();
  const suspicious_keywords = SUSPICIOUS_URL_KEYWORDS.filter((kw) =>
    fullPathAndQuery.includes(kw)
  );

  if (has_ip_host) {
    suspicious_indicators.push("URL uses a raw IP address instead of a domain name");
  }
  if (has_userinfo_at) {
    suspicious_indicators.push("URL contains '@' userinfo credentials, a common link-obfuscation technique");
  }
  if (has_punycode) {
    suspicious_indicators.push("Hostname uses Punycode (xn--) encoding (potential IDN homograph risk)");
  }
  if (unusual_port) {
    suspicious_indicators.push(`URL specifies non-standard port (:${parsed.port})`);
  }
  if (excessive_subdomains && suspicious_keywords.length > 0) {
    suspicious_indicators.push(
      `Excessive subdomain depth (${subdomainLabels.length} labels) paired with sensitive path keyword(s): ${suspicious_keywords.slice(0, 3).join(", ")}`
    );
  } else if (suspicious_keywords.length >= 2 && (insecure_http || has_ip_host || hostname.includes("-"))) {
    suspicious_indicators.push(
      `Suspicious credential/verification URL pattern detected (${suspicious_keywords.slice(0, 3).join(", ")})`
    );
  } else if (insecure_http && suspicious_keywords.some((k) => ["login", "signin", "password", "otp", "verify", "billing"].includes(k))) {
    suspicious_indicators.push(
      `Unencrypted HTTP URL requests sensitive action (${suspicious_keywords.slice(0, 2).join(", ")})`
    );
  }

  for (const [pattern, label] of LOOKALIKE_BRAND_PATTERNS) {
    if (pattern.test(hostname)) {
      suspicious_indicators.push(`Potential brand impersonation pattern in hostname: ${label}`);
    }
  }

  if (rawUrl.length >= 200) {
    suspicious_indicators.push(`Unusually long URL (${rawUrl.length} characters)`);
  }

  return {
    suspicious_indicators,
    has_ip_host,
    has_userinfo_at,
    has_punycode,
    excessive_subdomains,
    suspicious_keywords,
    insecure_http,
    unusual_port,
  };
}
