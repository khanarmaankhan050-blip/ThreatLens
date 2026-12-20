import type { SourceResult } from "@/lib/types";
import { getSourceStatusColor, getSourceStatusLabel } from "@/lib/utils";
import { Shield, AlertCircle, CheckCircle, Clock, WifiOff, Key } from "lucide-react";

function SourceIcon({ status }: { status: string }) {
  switch (status) {
    case "ANALYZED": return <Shield className="w-4 h-4 text-cyan-400" />;
    case "NO_MATCH":
    case "NOT_LISTED": return <CheckCircle className="w-4 h-4 text-green-400" />;
    case "NOT_CONFIGURED": return <Key className="w-4 h-4 text-gray-500" />;
    case "TIMEOUT":
    case "RATE_LIMITED": return <Clock className="w-4 h-4 text-yellow-400" />;
    case "ERROR":
    case "API_ERROR":
    case "INVALID_KEY": return <WifiOff className="w-4 h-4 text-red-400" />;
    default: return <AlertCircle className="w-4 h-4 text-gray-500" />;
  }
}

function FindingBadge({ finding }: { finding: string | null }) {
  if (!finding) return null;
  const styles: Record<string, string> = {
    malicious: "bg-red-400/10 text-red-400 border-red-400/30",
    suspicious: "bg-yellow-400/10 text-yellow-400 border-yellow-400/30",
    clean: "bg-green-400/10 text-green-400 border-green-400/30",
    not_listed: "bg-green-400/10 text-green-400 border-green-400/30",
    not_found: "bg-gray-400/10 text-gray-400 border-gray-400/30",
  };
  const labels: Record<string, string> = {
    malicious: "Malicious",
    suspicious: "Suspicious",
    clean: "Clean",
    not_listed: "Not Listed",
    not_found: "Not Found",
  };
  const cls = styles[finding] ?? "bg-gray-400/10 text-gray-400 border-gray-400/30";
  return (
    <span className={`inline-flex px-2 py-0.5 rounded text-xs border ${cls}`}>
      {labels[finding] ?? finding}
    </span>
  );
}

function StatRow({ label, value, valueColor }: { label: string; value: string; valueColor: string }) {
  return (
    <div className="flex items-center justify-between gap-2">
      <span className="text-slate-500 shrink-0">{label}</span>
      <span className={`font-medium truncate ${valueColor}`}>{value}</span>
    </div>
  );
}

// Type-safe raw summary accessors
function num(raw: Record<string, unknown>, key: string): number | null {
  const v = raw[key];
  return typeof v === "number" ? v : null;
}
function str(raw: Record<string, unknown>, key: string): string | null {
  const v = raw[key];
  return typeof v === "string" ? v : null;
}
function bool(raw: Record<string, unknown>, key: string): boolean | null {
  const v = raw[key];
  return typeof v === "boolean" ? v : null;
}
function arr(raw: Record<string, unknown>, key: string): string[] | null {
  const v = raw[key];
  return Array.isArray(v) ? (v as string[]) : null;
}

interface SourceCardProps {
  result: SourceResult;
}

export function SourceCard({ result }: SourceCardProps) {
  const raw = result.raw_summary ?? {};

  return (
    <div
      className="rounded-xl p-4 flex flex-col gap-3"
      style={{
        backgroundColor: "rgba(15, 23, 42, 0.8)",
        border: "1px solid rgba(6, 182, 212, 0.12)",
      }}
    >
      {/* Header */}
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <SourceIcon status={result.status} />
          <span className="text-sm font-semibold text-slate-200">{result.source}</span>
        </div>
        <span className={`text-xs font-semibold ${getSourceStatusColor(result.status)}`}>
          {getSourceStatusLabel(result.status)}
        </span>
      </div>

      <div className="h-px" style={{ backgroundColor: "rgba(6, 182, 212, 0.1)" }} />

      {/* Content */}
      <div className="space-y-1.5 text-xs">
        {result.finding && (
          <div className="flex items-center justify-between">
            <span className="text-slate-500">Finding</span>
            <FindingBadge finding={result.finding} />
          </div>
        )}

        {/* VirusTotal */}
        {result.source === "VirusTotal" && (() => {
          const mal = num(raw, "malicious");
          const sus = num(raw, "suspicious");
          const harm = num(raw, "harmless");
          const undet = num(raw, "undetected");
          const total = num(raw, "total_engines");
          const rep = num(raw, "reputation");
          const asn = num(raw, "asn");
          const asOwner = str(raw, "as_owner");
          const country = str(raw, "country");
          const lastScan = str(raw, "last_analysis_date");
          const flagged = Array.isArray(raw.flagged_vendors)
            ? (raw.flagged_vendors as Array<{ engine?: string; category?: string; result?: string }>)
            : [];
          return (
            <>
              {mal !== null && total !== null && total > 0 && (
                <StatRow
                  label="Vendor Ratio"
                  value={`${mal} / ${total} flagged`}
                  valueColor={mal >= 3 ? "text-red-400" : mal > 0 ? "text-yellow-400" : "text-green-400"}
                />
              )}
              {mal !== null && <StatRow label="Malicious" value={String(mal)} valueColor={mal > 0 ? "text-red-400" : "text-slate-300"} />}
              {sus !== null && <StatRow label="Suspicious" value={String(sus)} valueColor={sus > 0 ? "text-yellow-400" : "text-slate-300"} />}
              {harm !== null && <StatRow label="Harmless" value={String(harm)} valueColor="text-green-400" />}
              {undet !== null && <StatRow label="Undetected" value={String(undet)} valueColor="text-slate-400" />}
              {total !== null && <StatRow label="Total Engines" value={String(total)} valueColor="text-slate-300" />}
              {rep !== null && <StatRow label="Reputation" value={String(rep)} valueColor={rep < 0 ? "text-red-400" : "text-slate-300"} />}
              {asn !== null && <StatRow label="ASN" value={`AS${asn}${asOwner ? ` (${asOwner.slice(0, 20)})` : ""}`} valueColor="text-slate-300" />}
              {country && <StatRow label="Country" value={country} valueColor="text-slate-300" />}
              {lastScan && <StatRow label="Last Analyzed" value={new Date(lastScan).toLocaleDateString()} valueColor="text-slate-400" />}
              {flagged.length > 0 && (
                <div className="flex flex-col gap-1 pt-1">
                  <span className="text-slate-500">Flagged Vendors</span>
                  <div className="flex flex-wrap gap-1">
                    {flagged.slice(0, 6).map((v, idx) => (
                      <span
                        key={`${v.engine}-${idx}`}
                        className={`px-1.5 py-0.5 rounded text-[11px] border ${
                          v.category === "malicious"
                            ? "bg-red-500/10 text-red-300 border-red-500/25"
                            : "bg-yellow-500/10 text-yellow-300 border-yellow-500/25"
                        }`}
                      >
                        {v.engine}: {v.result}
                      </span>
                    ))}
                  </div>
                </div>
              )}
            </>
          );
        })()}

        {/* AbuseIPDB */}
        {result.source === "AbuseIPDB" && (() => {
          const score = num(raw, "abuse_confidence_score");
          const reports = num(raw, "total_reports");
          const distinctUsers = num(raw, "distinct_users");
          const country = str(raw, "country_code");
          const isp = str(raw, "isp");
          const domain = str(raw, "domain");
          const usageType = str(raw, "usage_type");
          const isTor = bool(raw, "is_tor");
          const lastReported = str(raw, "last_reported_at");
          const cats = arr(raw, "report_categories");
          return (
            <>
              {score !== null && (
                <StatRow
                  label="Abuse Confidence"
                  value={`${score}%`}
                  valueColor={score >= 50 ? "text-red-400" : score >= 20 ? "text-yellow-400" : "text-green-400"}
                />
              )}
              {reports !== null && (
                <StatRow
                  label="Total Reports"
                  value={distinctUsers !== null ? `${reports} (${distinctUsers} users)` : String(reports)}
                  valueColor="text-slate-300"
                />
              )}
              {country && <StatRow label="Country" value={country} valueColor="text-slate-300" />}
              {isp && <StatRow label="ISP" value={isp.slice(0, 30)} valueColor="text-slate-300" />}
              {domain && <StatRow label="Domain" value={domain} valueColor="text-slate-300" />}
              {usageType && <StatRow label="Usage" value={usageType.slice(0, 28)} valueColor="text-slate-300" />}
              {isTor && <StatRow label="Tor Exit Node" value="Yes" valueColor="text-yellow-400" />}
              {lastReported && <StatRow label="Last Reported" value={new Date(lastReported).toLocaleDateString()} valueColor="text-slate-400" />}
              {cats && cats.length > 0 && (
                <div className="flex flex-col gap-1 pt-1">
                  <span className="text-slate-500">Categories</span>
                  <div className="flex flex-wrap gap-1">
                    {cats.slice(0, 4).map((c) => (
                      <span key={c} className="px-1.5 py-0.5 rounded text-xs bg-slate-800 text-slate-400">{c}</span>
                    ))}
                  </div>
                </div>
              )}
            </>
          );
        })()}

        {/* URLhaus */}
        {result.source === "URLhaus" && (() => {
          const threat = str(raw, "threat");
          return threat ? <StatRow label="Threat Type" value={threat} valueColor="text-red-400" /> : null;
        })()}

        {/* Google Safe Browsing */}
        {result.source === "Google Safe Browsing" && (() => {
          const threatTypes = arr(raw, "threat_types");
          return threatTypes && threatTypes.length > 0
            ? <StatRow label="Threat Types" value={threatTypes.join(", ")} valueColor="text-red-400" />
            : null;
        })()}

        {/* GeminiAI */}
        {result.source === "GeminiAI" && (() => {
          const verdict    = str(raw, "verdict");
          const confidence = num(raw, "confidence");
          const reasoning  = str(raw, "reasoning");
          const categories = arr(raw, "categories");
          const verdictColor: Record<string, string> = {
            phishing:    "text-red-400",
            suspicious:  "text-yellow-400",
            legitimate:  "text-green-400",
            uncertain:   "text-slate-400",
          };
          return (
            <>
              {verdict && (
                <StatRow
                  label="AI Verdict"
                  value={verdict.charAt(0).toUpperCase() + verdict.slice(1)}
                  valueColor={verdictColor[verdict] ?? "text-slate-300"}
                />
              )}
              {confidence !== null && (
                <StatRow
                  label="Confidence"
                  value={`${confidence}%`}
                  valueColor={confidence >= 80 ? "text-red-400" : confidence >= 50 ? "text-yellow-400" : "text-slate-400"}
                />
              )}
              {categories && categories.length > 0 && (
                <div className="flex flex-col gap-1">
                  <span className="text-slate-500">Categories</span>
                  <div className="flex flex-wrap gap-1">
                    {categories.slice(0, 4).map((c) => (
                      <span key={c} className="px-1.5 py-0.5 rounded text-xs bg-slate-800 text-slate-400">
                        {c.replace(/_/g, " ")}
                      </span>
                    ))}
                  </div>
                </div>
              )}
              {reasoning && (
                <div className="flex flex-col gap-0.5 pt-0.5">
                  <span className="text-slate-500">Reasoning</span>
                  <span className="text-slate-400 text-xs leading-relaxed">{reasoning}</span>
                </div>
              )}
            </>
          );
        })()}

        {/* EmailRep */}
        {result.source === "EmailRep" && (() => {
          const reputation = str(raw, "reputation");
          const suspicious = bool(raw, "suspicious");
          const disposable = bool(raw, "disposable");
          return (
            <>
              {reputation && <StatRow label="Reputation" value={reputation} valueColor="text-slate-300" />}
              {suspicious !== null && (
                <StatRow label="Suspicious" value={suspicious ? "Yes" : "No"} valueColor={suspicious ? "text-yellow-400" : "text-green-400"} />
              )}
              {disposable && <StatRow label="Disposable" value="Yes (indicator only)" valueColor="text-yellow-400" />}
            </>
          );
        })()}

        {/* IPClassification (Documentation / Non-routable) */}
        {result.source === "IPClassification" && (() => {
          const rangeLabel = str(raw, "range_label");
          const note = str(raw, "note");
          return (
            <>
              {rangeLabel && <StatRow label="Range" value={rangeLabel} valueColor="text-amber-400" />}
              <StatRow label="Routable" value="No (Special-Use)" valueColor="text-slate-400" />
              {note && <p className="text-slate-400 text-xs pt-1 leading-relaxed">{note}</p>}
            </>
          );
        })()}

        {/* EmailHeaders */}
        {result.source === "EmailHeaders" && (() => {
          const spf = str(raw, "spf") ?? "UNKNOWN";
          const dkim = str(raw, "dkim") ?? "UNKNOWN";
          const dmarc = str(raw, "dmarc") ?? "UNKNOWN";
          const mismatch = bool(raw, "reply_to_mismatch");
          const authColor = (v: string) =>
            v === "PASS" ? "text-green-400" : v === "FAIL" ? "text-red-400" : v === "SOFTFAIL" ? "text-yellow-400" : "text-slate-400";
          return (
            <>
              <StatRow label="SPF" value={spf} valueColor={authColor(spf)} />
              <StatRow label="DKIM" value={dkim} valueColor={authColor(dkim)} />
              <StatRow label="DMARC" value={dmarc} valueColor={authColor(dmarc)} />
              {mismatch !== null && (
                <StatRow label="Reply-To Match" value={mismatch ? "Mismatch" : "Aligned / N/A"} valueColor={mismatch ? "text-yellow-400" : "text-slate-300"} />
              )}
            </>
          );
        })()}

        {/* ContentAnalysis */}
        {result.source === "ContentAnalysis" && (() => {
          const total = num(raw, "total_signals") ?? 0;
          const urg = num(raw, "urgency_count") ?? 0;
          const cred = bool(raw, "credential_request");
          const otp = bool(raw, "otp_request");
          const pay = bool(raw, "suspicious_payment");
          const threat = bool(raw, "account_threat");
          const se = bool(raw, "social_engineering");
          const att = arr(raw, "attachment_references");
          return (
            <>
              <StatRow label="Signals Detected" value={String(total)} valueColor={total > 0 ? "text-yellow-400" : "text-green-400"} />
              {urg > 0 && <StatRow label="Urgency" value={`${urg} pattern(s)`} valueColor="text-yellow-400" />}
              {cred && <StatRow label="Credential Ask" value="Detected" valueColor="text-yellow-400" />}
              {otp && <StatRow label="OTP Request" value="Detected" valueColor="text-yellow-400" />}
              {pay && <StatRow label="Payment Lure" value="Detected" valueColor="text-yellow-400" />}
              {threat && <StatRow label="Account Threat" value="Detected" valueColor="text-yellow-400" />}
              {se && <StatRow label="Social Eng." value="Detected" valueColor="text-yellow-400" />}
              {att && att.length > 0 && <StatRow label="Attachments" value={att.slice(0, 2).join(", ")} valueColor="text-yellow-400" />}
              {total === 0 && <p className="text-slate-400 text-xs pt-0.5">No suspicious subject/body patterns detected.</p>}
            </>
          );
        })()}

        {/* DNS */}
        {result.source === "DNS" && (() => {
          const domain = str(raw, "domain");
          const hasSpf = bool(raw, "has_spf_record");
          const hasDmarc = bool(raw, "has_dmarc_record");
          const mx = arr(raw, "mx_records");
          return (
            <>
              {domain && <StatRow label="Domain" value={domain} valueColor="text-slate-300" />}
              {mx && <StatRow label="MX Records" value={mx.length > 0 ? `${mx.length} found` : "None"} valueColor={mx.length > 0 ? "text-slate-300" : "text-yellow-400"} />}
              {hasSpf !== null && <StatRow label="SPF DNS Policy" value={hasSpf ? "Present" : "Missing"} valueColor={hasSpf ? "text-cyan-400" : "text-slate-400"} />}
              {hasDmarc !== null && <StatRow label="DMARC DNS Policy" value={hasDmarc ? "Present" : "Missing"} valueColor={hasDmarc ? "text-cyan-400" : "text-slate-400"} />}
            </>
          );
        })()}

        {/* URLPatterns */}
        {result.source === "URLPatterns" && (() => {
          const indicators = arr(raw, "indicators");
          return indicators && indicators.length > 0 ? (
            <ul className="space-y-1 text-amber-300 text-xs">
              {indicators.slice(0, 4).map((ind, idx) => (
                <li key={idx}>• {ind}</li>
              ))}
            </ul>
          ) : null;
        })()}

        {/* Error / unconfigured state */}
        {result.status !== "ANALYZED" && result.status !== "NO_MATCH" && result.status !== "NOT_LISTED" && (
          <div className="pt-1">
            <p className="text-slate-500 italic text-xs">
              {result.status === "NOT_CONFIGURED"
                ? "Configure the API key in environment variables to enable this source."
                : (result.error ?? "Source unavailable for this analysis.")}
            </p>
          </div>
        )}
      </div>

      {result.checked_at && (
        <p className="text-xs text-slate-600 mt-auto">
          Checked: {new Date(result.checked_at).toLocaleTimeString()}
        </p>
      )}
    </div>
  );
}
