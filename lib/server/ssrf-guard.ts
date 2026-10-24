import { lookup } from "dns/promises";

// ============================================================
// SSRF GUARD — Blocks requests to private/internal networks
// This MUST be called before any outbound HTTP request to
// a user-supplied URL or resolved IP address.
// ============================================================

// Private/reserved IPv4 ranges to block
const BLOCKED_IPV4_RANGES: [number, number, number][] = [
  // [network_int, mask_bits, description]
  [0x7f000000, 8, 127],   // 127.0.0.0/8  loopback
  [0x0a000000, 8, 10],    // 10.0.0.0/8   private
  [0xac100000, 12, 172],  // 172.16.0.0/12 private
  [0xc0a80000, 16, 192],  // 192.168.0.0/16 private
  [0xa9fe0000, 16, 169],  // 169.254.0.0/16 link-local / cloud metadata
  [0x64400000, 10, 100],  // 100.64.0.0/10 CGNAT
  [0x00000000, 8, 0],     // 0.0.0.0/8
  [0xe0000000, 4, 224],   // 224.0.0.0/4 multicast
  [0xf0000000, 4, 240],   // 240.0.0.0/4 reserved
];

function ipv4ToInt(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let result = 0;
  for (const part of parts) {
    const n = parseInt(part, 10);
    if (isNaN(n) || n < 0 || n > 255) return null;
    result = (result << 8) | n;
  }
  return result >>> 0;
}

export function isPrivateIPv4(ip: string): boolean {
  const int = ipv4ToInt(ip);
  if (int === null) return true; // invalid = block
  for (const [network, bits] of BLOCKED_IPV4_RANGES) {
    const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
    if ((int & mask) === (network & mask)) return true;
  }
  return false;
}

export function isPrivateIPv6(ip: string): boolean {
  const lower = ip.toLowerCase().replace(/\[|\]/g, "");
  // ::1 loopback
  if (lower === "::1" || lower === "0:0:0:0:0:0:0:1") return true;
  // fc00::/7 unique local
  if (/^f[cd]/i.test(lower)) return true;
  // fe80::/10 link-local
  if (/^fe[89ab]/i.test(lower)) return true;
  // ::ffff:0:0/96 IPv4-mapped
  if (lower.startsWith("::ffff:")) {
    const ipv4part = lower.replace("::ffff:", "");
    return isPrivateIPv4(ipv4part);
  }
  return false;
}

export function isPrivateIP(ip: string): boolean {
  if (ip.includes(":")) return isPrivateIPv6(ip);
  return isPrivateIPv4(ip);
}

const BLOCKED_HOSTNAMES = new Set([
  "localhost",
  "metadata.google.internal",
  "169.254.169.254",
  "instance-data",
  "ip-api.com",  // not blocked, just example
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
  if (/^\d+\.\d+\.\d+\.\d+$/.test(h) || h.includes(":")) {
    if (isPrivateIP(h)) {
      return { safe: false, reason: `Blocked private IP: ${hostname}` };
    }
    return { safe: true, reason: "Public IP", resolvedIPs: [h] };
  }

  // Resolve DNS and check all returned IPs
  try {
    const result = await lookup(hostname, { all: true });
    const ips = result.map((r) => r.address);

    for (const ip of ips) {
      if (isPrivateIP(ip)) {
        return { safe: false, reason: `Hostname resolves to private IP: ${ip}`, resolvedIPs: ips };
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
