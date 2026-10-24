// =========================================================
// SCORING WEIGHTS — All centralized here, fully documented
// These determine how actual evidence affects the score.
// DO NOT scatter weights across the codebase.
// =========================================================

// --- Strong Malicious Evidence ---
export const VIRUSTOTAL_MALICIOUS_THRESHOLD = 3; // # detections before flagging malicious
export const VIRUSTOTAL_MALICIOUS_WEIGHT = 40;   // points toward malicious score
export const VIRUSTOTAL_SUSPICIOUS_WEIGHT = 20;  // points toward suspicious score
export const VIRUSTOTAL_CLEAN_WEIGHT = 20;        // points toward safe score (when 0 detections)

export const GSB_MATCH_WEIGHT = 50;               // Google Safe Browsing match → malicious
export const GSB_NO_MATCH_WEIGHT = 15;            // GSB clean → safe


export const URLHAUS_MALWARE_WEIGHT = 45;         // URLhaus malware URL → malicious
export const URLHAUS_NOT_LISTED_WEIGHT = 10;      // Not in URLhaus → safe

export const ABUSEIPDB_HIGH_CONFIDENCE_THRESHOLD = 50; // % confidence considered high
export const ABUSEIPDB_HIGH_WEIGHT = 30;               // high confidence → malicious
export const ABUSEIPDB_MEDIUM_THRESHOLD = 20;
export const ABUSEIPDB_MEDIUM_WEIGHT = 15;             // medium confidence → suspicious
export const ABUSEIPDB_LOW_WEIGHT = 5;                 // low confidence → safe

// --- Suspicious Evidence ---
export const REPLY_TO_MISMATCH_WEIGHT = 15;       // From domain ≠ Reply-To domain
export const SPF_FAIL_WEIGHT = 15;                // SPF check failed
export const DKIM_FAIL_WEIGHT = 15;               // DKIM check failed
export const DMARC_FAIL_WEIGHT = 15;              // DMARC check failed
export const TLS_INVALID_WEIGHT = 20;             // TLS cert invalid
export const TLS_HOSTNAME_MISMATCH_WEIGHT = 25;   // TLS hostname mismatch
export const TLS_EXPIRED_WEIGHT = 20;             // TLS cert expired
export const REDIRECT_CHAIN_LONG_THRESHOLD = 3;   // # hops considered "long"
export const REDIRECT_CHAIN_LONG_WEIGHT = 10;     // long redirect chain

// --- Benign Evidence ---
export const TLS_VALID_WEIGHT = 10;               // TLS cert valid → safe
export const SPF_PASS_WEIGHT = 5;                 // SPF pass → safe
export const DKIM_PASS_WEIGHT = 5;                // DKIM pass → safe
export const DMARC_PASS_WEIGHT = 5;               // DMARC pass → safe

// --- Risk Level Thresholds (based on combined malicious+suspicious score 0-100) ---
// Calculated as: malicious_pct + (suspicious_pct * 0.5)
export const RISK_CRITICAL_THRESHOLD = 70;
export const RISK_HIGH_THRESHOLD = 40;
export const RISK_MEDIUM_THRESHOLD = 20;
// Below MEDIUM_THRESHOLD = LOW

// --- Analysis Quality Thresholds ---
export const QUALITY_HIGH_MIN_SOURCES = 4;   // ≥4 successful sources = HIGH quality
export const QUALITY_MEDIUM_MIN_SOURCES = 2; // ≥2 successful sources = MEDIUM quality
// < MEDIUM = LIMITED quality

// --- Gemini AI Evidence Weights ---
// Gemini "phishing" verdict → malicious evidence (weight scaled by confidence band)
export const GEMINI_PHISHING_HIGH_WEIGHT = 35;   // confidence ≥ 80
export const GEMINI_PHISHING_MED_WEIGHT = 20;    // confidence 50-79
// Gemini "suspicious" verdict → suspicious evidence
export const GEMINI_SUSPICIOUS_HIGH_WEIGHT = 20; // confidence ≥ 70
export const GEMINI_SUSPICIOUS_LOW_WEIGHT = 10;  // confidence < 70
// Gemini "legitimate" verdict → NOT scored (informational only).
// Reason: Gemini cannot access full TI feeds, DNSBL, or VT data.
//         A "clean" AI verdict MUST NOT cancel confirmed malicious TI findings.
// Gemini "uncertain" verdict → NOT scored (no evidence added).
