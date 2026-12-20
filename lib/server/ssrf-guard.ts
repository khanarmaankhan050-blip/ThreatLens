import { lookup } from "dns/promises";
import { isIP } from "net";

// ============================================================
// SSRF GUARD & IP CLASSIFICATION
// Identifies public, private, loopback, link-local, CGNAT,
// multicast, documentation (RFC 5737 / RFC 3849), and reserved IPs.
// MUST be called before any outbound HTTP/TLS request.
// ============================================================

export type IpRangeCategory =
  | "public"
  | "private"
  | "loopback"
  | "link_local"
  | "cgnat"
  | "multicast"
  | "documentation"
  | "reserved"
  | "invalid";

export interface IpClassification {
  category: IpRangeCategory;
  label: string;
  routable: boolean;
}

const IPV4_SPECIAL_RANGES: Array<[number, number, IpRangeCategory, string]> = [
  [0x00000000, 8, "reserved", "RFC 1122 'This' Network (0.0.0.0/8)"],
  [0x0a000000, 8, "private", "RFC 1918 Private Network (10.0.0.0/8)"],
  [0x64400000, 10, "cgnat", "RFC 6598 Shared/CGNAT Space (100.64.0.0/10)"],
  [0x7f000000, 8, "loopback", "RFC 1122 Loopback (127.0.0.0/8)"],
  [0xa9fe0000, 16, "link_local", "RFC 3927 Link-Local / Metadata (169.254.0.0/16)"],
  [0xac100000, 12, "private", "RFC 1918 Private Network (172.16.0.0/12)"],
  [0xc0000000, 24, "reserved", "RFC 6890 IETF Protocol Assignments (192.0.0.0/24)"],
  [0xc0000200, 24, "documentation", "RFC 5737 TEST-NET-1 Documentation (192.0.2.0/24)"],
  [0xc0a80000, 16, "private", "RFC 1918 Private Network (192.168.0.0/16)"],
  [0xc6120000, 15, "reserved", "RFC 2544 Benchmarking (198.18.0.0/15)"],
  [0xc6336400, 24, "documentation", "RFC 5737 TEST-NET-2 Documentation (198.51.100.0/24)"],
  [0xcb007100, 24, "documentation", "RFC 5737 TEST-NET-3 Documentation (203.0.113.0/24)"],
  [0xe0000000, 4, "multicast", "Multicast Address Space (224.0.0.0/4)"],
  [0xf0000000, 4, "reserved", "Reserved / Future Use (240.0.0.0/4)"],
];

function ipv4ToInt(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let result = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    result = (result << 8) | n;
  }
  return result >>> 0;
}

export function classifyIpAddress(rawIp: string): IpClassification {
  const ip = rawIp.trim().replace(/\[|\]/g, "");
  const version = isIP(ip);
  if (version === 0) {
    return { category: "invalid", label: "Invalid IP address", routable: false };
  }

  if (version === 4) {
    const int = ipv4ToInt(ip);
    if (int === null) {
      return { category: "invalid", label: "Invalid IPv4 address", routable: false };
    }
    for (const [network, bits, category, label] of IPV4_SPECIAL_RANGES) {
      const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
      if ((int & mask) === (network & mask)) {
        return { category, label, routable: false };
      }
    }
    return { category: "public", label: "Public IPv4 Address", routable: true };
  }

  // IPv6 classification
  const lower = ip.toLowerCase();
  if (lower === "::" || lower === "0:0:0:0:0:0:0:0") {
    return { category: "reserved", label: "Unspecified IPv6 (::)", routable: false };
  }
  if (lower === "::1" || lower === "0:0:0:0:0:0:0:1") {
    return { category: "loopback", label: "IPv6 Loopback (::1)", routable: false };
  }
  if (/^f[cd]/i.test(lower)) {
    return { category: "private", label: "RFC 4193 Unique Local IPv6 (fc00::/7)", routable: false };
  }
  if (/^fe[89ab]/i.test(lower)) {
    return { category: "link_local", label: "IPv6 Link-Local (fe80::/10)", routable: false };
  }
  if (/^ff/i.test(lower)) {
    return { category: "multicast", label: "IPv6 Multicast (ff00::/8)", routable: false };
  }
  if (/^2001:0?db8:/i.test(lower)) {
    return { category: "documentation", label: "RFC 3849 IPv6 Documentation (2001:db8::/32)", routable: false };
  }
  if (lower.startsWith("::ffff:")) {
    const ipv4part = lower.replace("::ffff:", "");
    return classifyIpAddress(ipv4part);
  }
  return { category: "public", label: "Public IPv6 Address", routable: true };
}

export function isDocumentationIP(ip: string): boolean {
  return classifyIpAddress(ip).category === "documentation";
}

export function isPrivateIPv4(ip: string): boolean {
  if (isIP(ip) !== 4) return true;
  return !classifyIpAddress(ip).routable;
}

export function isPrivateIPv6(ip: string): boolean {
  const clean = ip.toLowerCase().replace(/\[|\]/g, "");
  if (isIP(clean) !== 6) return true;
  return !classifyIpAddress(clean).routable;
}

export function isPrivateIP(ip: string): boolean {
  return !classifyIpAddress(ip).routable;
}

const BLOCKED_HOSTNAMES = new Set([
  "localhost",
  "metadata.google.internal",
  "169.254.169.254",
  "instance-data",
]);

export interface SSRFCheckResult {
  safe: boolean;
  reason: string;
  resolvedIPs?: string[];
}

export async function validateHostname(hostname: string): Promise<SSRFCheckResult> {
  if (!hostname) return { safe: false, reason: "Empty hostname" };

  const h = hostname.toLowerCase().replace(/\.$/, "");

  // Block internal hostnames
  if (BLOCKED_HOSTNAMES.has(h)) {
    return { safe: false, reason: `Blocked hostname: ${hostname}` };
  }

  // Block .local, .internal, .localhost TLDs
  if (h.endsWith(".local") || h.endsWith(".internal") || h.endsWith(".localhost")) {
    return { safe: false, reason: `Blocked internal TLD: ${hostname}` };
  }

  // If hostname is already an IP, check directly
  if (isIP(h.replace(/\[|\]/g, "")) !== 0) {
    const cls = classifyIpAddress(h);
    if (!cls.routable) {
      return { safe: false, reason: `Blocked non-public IP (${cls.label}): ${hostname}` };
    }
    return { safe: true, reason: "Public IP", resolvedIPs: [h] };
  }

  // Resolve DNS and check all returned IPs
  try {
    const result = await lookup(hostname, { all: true });
    const ips = result.map((r) => r.address);

    for (const ip of ips) {
      const cls = classifyIpAddress(ip);
      if (!cls.routable) {
        return {
          safe: false,
          reason: `Hostname resolves to non-public IP (${cls.label}): ${ip}`,
          resolvedIPs: ips,
        };
      }
    }

    return { safe: true, reason: "All resolved IPs are public", resolvedIPs: ips };
  } catch {
    // DNS resolution failed — cannot verify, treat as unsafe for fetching
    return { safe: false, reason: `Cannot resolve hostname: ${hostname}` };
  }
}

export async function validateUrlForFetching(url: string): Promise<SSRFCheckResult> {
  try {
    const parsed = new URL(url);
    if (!["http:", "https:"].includes(parsed.protocol)) {
      return { safe: false, reason: `Unsupported protocol: ${parsed.protocol}` };
    }
    return validateHostname(parsed.hostname);
  } catch {
    return { safe: false, reason: "Invalid URL format" };
  }
}
