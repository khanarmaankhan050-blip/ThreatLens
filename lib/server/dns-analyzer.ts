import { resolve, Resolver } from "dns/promises";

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
  lookup_time_ms: number;
}

async function safeResolve<T>(
  resolver: Resolver,
  hostname: string,
  type: "A" | "AAAA" | "MX" | "NS" | "TXT" | "CNAME"
): Promise<T[]> {
  try {
    const result = await resolver.resolve(hostname, type);
    return result as T[];
  } catch {
    return [];
  }
}

export async function analyzeDns(hostname: string): Promise<DnsResult> {
  const start = Date.now();
  const resolver = new Resolver();
  resolver.setServers(["8.8.8.8", "1.1.1.1"]); // Use reliable public resolvers

  const [
    aRecords,
    aaaaRecords,
    mxRaw,
    nsRaw,
    txtRaw,
    cnameRaw,
  ] = await Promise.all([
    safeResolve<string>(resolver, hostname, "A"),
    safeResolve<string>(resolver, hostname, "AAAA"),
    safeResolve<{ priority: number; exchange: string }>(resolver, hostname, "MX"),
    safeResolve<string>(resolver, hostname, "NS"),
    safeResolve<string[]>(resolver, hostname, "TXT"),
    safeResolve<string>(resolver, hostname, "CNAME"),
  ]);

  const txtFlattened = txtRaw.flat().map((s) => (Array.isArray(s) ? s.join("") : s));
  const mxRecords = mxRaw.map((m) => `${m.priority} ${m.exchange}`);

  // Extract SPF record (starts with "v=spf1")
  const spfRecord = txtFlattened.find((t) => t.toLowerCase().startsWith("v=spf1")) ?? null;

  // Extract DMARC record — check _dmarc.hostname separately
  let dmarcRecord: string | null = null;
  try {
    const dmarcTxt = await resolver.resolve(`_dmarc.${hostname}`, "TXT");
    const flat = dmarcTxt.flat().map((s) => (Array.isArray(s) ? s.join("") : s));
    dmarcRecord = flat.find((t) => t.toLowerCase().startsWith("v=dmarc1")) ?? null;
  } catch {
    // No DMARC record found
  }

  const resolvedIPs = [...aRecords, ...aaaaRecords];
  const elapsed = Date.now() - start;

  return {
    a_records: aRecords,
    aaaa_records: aaaaRecords,
    mx_records: mxRecords,
    ns_records: nsRaw,
    txt_records: txtFlattened,
    cname_records: cnameRaw,
    spf_record: spfRecord,
    dmarc_record: dmarcRecord,
    resolved_ips: resolvedIPs,
    error: resolvedIPs.length === 0 && cnameRaw.length === 0 ? "Domain did not resolve" : null,
    lookup_time_ms: elapsed,
  };
}
