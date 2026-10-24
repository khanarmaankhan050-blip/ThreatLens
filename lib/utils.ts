import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";
import type { RiskLevel, AnalysisQuality, SourceStatus } from "./types";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

// Map internal risk level (LOW/MEDIUM/HIGH/CRITICAL/UNKNOWN) → display label (SAFE/SUSPICIOUS/MALICIOUS/UNKNOWN)
export function getRiskDisplayLabel(risk: string | null | undefined): string {
  switch (risk) {
    case "LOW":      return "SAFE";
    case "MEDIUM":   return "SUSPICIOUS";
    case "HIGH":     return "MALICIOUS";
    case "CRITICAL": return "MALICIOUS";
    case "UNKNOWN":  return "UNKNOWN";
    default:         return "UNKNOWN";
  }
}

export function getRiskColor(risk: RiskLevel | string | null | undefined): string {
  switch (risk) {
    case "LOW":      return "text-green-400";
    case "MEDIUM":   return "text-yellow-400";
    case "HIGH":     return "text-orange-400";
    case "CRITICAL": return "text-red-400";
    default:         return "text-gray-400";
  }
}

export function getRiskBgColor(risk: RiskLevel | string | null | undefined): string {
  switch (risk) {
    case "LOW":      return "bg-green-400/10 border-green-400/30 text-green-400";
    case "MEDIUM":   return "bg-yellow-400/10 border-yellow-400/30 text-yellow-400";
    case "HIGH":     return "bg-orange-400/10 border-orange-400/30 text-orange-400";
    case "CRITICAL": return "bg-red-400/10 border-red-400/30 text-red-400";
    default:         return "bg-gray-400/10 border-gray-400/30 text-gray-400";
  }
}

// Inline style version of risk badge styles (for components using inline styles)
export function getRiskBadgeStyle(risk: string | null | undefined): React.CSSProperties {
  switch (risk) {
    case "LOW":      return { backgroundColor: "rgba(16,185,129,0.1)", color: "#10b981", border: "1px solid rgba(16,185,129,0.3)" };
    case "MEDIUM":   return { backgroundColor: "rgba(245,158,11,0.1)", color: "#f59e0b", border: "1px solid rgba(245,158,11,0.3)" };
    case "HIGH":     return { backgroundColor: "rgba(249,115,22,0.1)", color: "#f97316", border: "1px solid rgba(249,115,22,0.3)" };
    case "CRITICAL": return { backgroundColor: "rgba(239,68,68,0.1)", color: "#ef4444", border: "1px solid rgba(239,68,68,0.3)" };
    default:         return { backgroundColor: "rgba(107,114,128,0.1)", color: "#9ca3af", border: "1px solid rgba(107,114,128,0.3)" };
  }
}

export function getQualityColor(quality: AnalysisQuality | string | null | undefined): string {
  switch (quality) {
    case "HIGH":    return "text-green-400";
    case "MEDIUM":  return "text-yellow-400";
    case "LIMITED": return "text-orange-400";
    default:        return "text-gray-400";
  }
}

export function getSourceStatusColor(status: SourceStatus | string): string {
  switch (status) {
    case "ANALYZED":    return "text-cyan-400";
    case "NO_MATCH":
    case "NOT_LISTED":  return "text-green-400";
    case "NOT_CONFIGURED": return "text-gray-400";
    case "TIMEOUT":
    case "RATE_LIMITED": return "text-yellow-400";
    case "ERROR":
    case "API_ERROR":
    case "INVALID_KEY": return "text-red-400";
    default:            return "text-gray-400";
  }
}

export function getSourceStatusLabel(status: SourceStatus | string): string {
  switch (status) {
    case "ANALYZED":       return "Analyzed";
    case "NO_MATCH":       return "No Match";
    case "NOT_LISTED":     return "Not Listed";
    case "NOT_CONFIGURED": return "Not Configured";
    case "TIMEOUT":        return "Timeout";
    case "RATE_LIMITED":   return "Rate Limited";
    case "ERROR":          return "Error";
    case "API_ERROR":      return "API Error";
    case "INVALID_KEY":    return "Invalid Key";
    case "CONFIGURED":     return "Configured";
    case "ONLINE":         return "Online";
    case "UNAVAILABLE":    return "Unavailable";
    default:               return status;
  }
}

export function getEvidenceIcon(type: string): string {
  switch (type) {
    case "malicious":     return "🔴";
    case "suspicious":    return "⚠️";
    case "benign":        return "✅";
    case "informational": return "ℹ️";
    default:              return "•";
  }
}

export function formatDateTime(isoString: string | null | undefined): string {
  if (!isoString) return "Unknown";
  try {
    return new Date(isoString).toLocaleString();
  } catch {
    return isoString;
  }
}

export function formatTimeOnly(isoString: string | null | undefined): string {
  if (!isoString) return "";
  try {
    return new Date(isoString).toLocaleTimeString();
  } catch {
    return isoString;
  }
}

export function truncate(str: string, maxLen: number): string {
  if (str.length <= maxLen) return str;
  return str.slice(0, maxLen) + "…";
}

export function getIndicatorTypeLabel(type: string): string {
  const labels: Record<string, string> = {
    url: "URL",
    ip: "IP Address",
    email_message: "Email Message",
  };
  return labels[type] ?? type;
}
