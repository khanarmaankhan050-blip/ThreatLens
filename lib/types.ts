// Analysis types — only URL, IP, Email Message
export type AnalysisType = "url" | "ip" | "email_message";
export type IndicatorType = "url" | "ip" | "email_message";
export type RiskLevel = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL" | "UNKNOWN";
export type AnalysisQuality = "HIGH" | "MEDIUM" | "LIMITED";
export type SourceStatus =
  | "ANALYZED"
  | "NOT_CONFIGURED"
  | "TIMEOUT"
  | "RATE_LIMITED"
  | "ERROR"
  | "API_ERROR"
  | "NO_MATCH"
  | "NOT_LISTED"
  | "INVALID_KEY"
  | "UNAVAILABLE";
export type EvidenceType = "malicious" | "suspicious" | "benign" | "informational";
export type ApiServiceStatus = "ONLINE" | "UNAVAILABLE" | "NOT_CONFIGURED" | "RATE_LIMITED" | "TIMEOUT";

export interface ScoreBreakdown {
  malicious_points: number;
  suspicious_points: number;
  benign_points: number;
  total_points: number;
  deduplicated_count: number;
}

export interface ScoreResult {
  safe: number;
  suspicious: number;
  malicious: number;
  risk_level: RiskLevel;
  analysis_quality: AnalysisQuality;
  insufficient_evidence: boolean;
  breakdown?: ScoreBreakdown;
}

export interface SourceResult {
  source: string;
  status: SourceStatus;
  checked_at: string;
  finding: string | null;
  severity: string | null;
  raw_summary: Record<string, unknown> | null;
  error: string | null;
}

export interface EvidenceItem {
  evidence_type: EvidenceType;
  source: string;
  description: string;
  weight: number;
  timestamp: string;
}

export interface DnsResult {
  a_records: string[];
  aaaa_records: string[];
  mx_records: string[];
  ns_records: string[];
  txt_records: string[];
  cname_records: string[];
  spf_record: string | null;
  dmarc_record: string | null;
  resolved_ips: string[];
  error: string | null;
}

export interface TlsResult {
  valid: boolean;
  hostname_match: boolean;
  issuer: string | null;
  subject: string | null;
  not_before: string | null;
  not_after: string | null;
  days_until_expiry: number | null;
  serial_number: string | null;
  protocol: string | null;
  error: string | null;
}

export interface RedirectHop {
  url: string;
  status_code: number;
  timestamp: string;
}

export interface EmailBodyAnalysis {
  subject: string | null;
  urgency_count: number;
  credential_request: boolean;
  otp_request: boolean;
  suspicious_payment: boolean;
  account_threat: boolean;
  social_engineering: boolean;
  suspicious_instruction: boolean;
  attachment_references: string[];
  impersonation_brands: string[];
  suspicious_urls: Array<{ url: string; indicators: string[] }>;
  total_signals: number;
}

export interface EmailAuth {
  spf: string | null;
  dkim: string | null;
  dmarc: string | null;
  dkim_signature_present?: boolean;
  from_domain: string | null;
  reply_to_domain: string | null;
  reply_to_mismatch: boolean;
  sender_ip: string | null;
  extracted_urls: string[];
  body_analysis?: EmailBodyAnalysis;
}

export interface AnalysisResult {
  id: string;
  indicator: string;
  indicator_type: IndicatorType;
  normalized_indicator: string;
  created_at: string;
  score: ScoreResult;
  sources: SourceResult[];
  evidence: EvidenceItem[];
  dns: DnsResult | null;
  tls: TlsResult | null;
  redirect_chain: RedirectHop[];
  email_auth: EmailAuth | null;
  extracted_links: string[] | null;
  sources_checked: number;
  sources_available: number;
  analysis_note: string | null;
}

export interface HistoryItem {
  id: string;
  indicator: string;
  indicator_type: IndicatorType;
  risk_level: RiskLevel | null;
  safe_score: number | null;
  suspicious_score: number | null;
  malicious_score: number | null;
  insufficient_evidence: boolean;
  created_at: string;
}

export interface ApiStatus {
  service: string;
  status: ApiServiceStatus;
  last_checked: string;
  response_time_ms: number | null;
  error: string | null;
}

export interface StatusResponse {
  services: ApiStatus[];
  checked_at: string;
}
