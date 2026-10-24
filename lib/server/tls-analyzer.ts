import * as tls from "tls";
import * as net from "net";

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

export function analyzeTls(hostname: string, port = 443, timeoutMs = 8000): Promise<TlsResult> {
  return new Promise((resolve) => {
    const timeout = setTimeout(() => {
      socket.destroy();
      resolve({
        valid: false,
        hostname_match: false,
        issuer: null,
        subject: null,
        not_before: null,
        not_after: null,
        days_until_expiry: null,
        serial_number: null,
        protocol: null,
        error: "Connection timed out",
      });
    }, timeoutMs);

    const socket = tls.connect(
      { host: hostname, port, servername: hostname, rejectUnauthorized: false },
      () => {
        clearTimeout(timeout);
        try {
          const cert = socket.getPeerCertificate(true);
          const protocol = socket.getProtocol();

          if (!cert || !cert.subject) {
            socket.destroy();
            resolve({
              valid: false,
              hostname_match: false,
              issuer: null,
              subject: null,
              not_before: null,
              not_after: null,
              days_until_expiry: null,
              serial_number: null,
              protocol: protocol ?? null,
              error: "No certificate returned",
            });
            return;
          }

          const notBefore = cert.valid_from ? new Date(cert.valid_from) : null;
          const notAfter = cert.valid_to ? new Date(cert.valid_to) : null;
          const now = new Date();

          const daysUntilExpiry = notAfter
            ? Math.floor((notAfter.getTime() - now.getTime()) / (1000 * 60 * 60 * 24))
            : null;

          const isExpired = notAfter ? notAfter < now : true;
          const isNotYetValid = notBefore ? notBefore > now : false;
          const certValid = !isExpired && !isNotYetValid;

          // Check hostname match against SANs and CN
          let hostnameMatch = false;
          try {
            // tls.checkServerIdentity throws if mismatch
            tls.checkServerIdentity(hostname, cert);
            hostnameMatch = true;
          } catch {
            hostnameMatch = false;
          }

          const subjectCN =
            typeof cert.subject === "string"
              ? cert.subject
              : cert.subject?.CN ?? null;
          const issuerCN =
            typeof cert.issuer === "string"
              ? cert.issuer
              : cert.issuer?.O ?? cert.issuer?.CN ?? null;

          socket.destroy();
          resolve({
            valid: certValid,
            hostname_match: hostnameMatch,
            issuer: issuerCN ? String(issuerCN) : null,
            subject: subjectCN ? String(subjectCN) : null,
            not_before: notBefore?.toISOString() ?? null,
            not_after: notAfter?.toISOString() ?? null,
            days_until_expiry: daysUntilExpiry,
            serial_number: cert.serialNumber ?? null,
            protocol: protocol ?? null,
            error: null,
          });
        } catch (err) {
          socket.destroy();
          resolve({
            valid: false,
            hostname_match: false,
            issuer: null,
            subject: null,
            not_before: null,
            not_after: null,
            days_until_expiry: null,
            serial_number: null,
            protocol: null,
            error: err instanceof Error ? err.message : "TLS inspection error",
          });
        }
      }
    );

    socket.on("error", (err) => {
      clearTimeout(timeout);
      resolve({
        valid: false,
        hostname_match: false,
        issuer: null,
        subject: null,
        not_before: null,
        not_after: null,
        days_until_expiry: null,
        serial_number: null,
        protocol: null,
        error: err.message,
      });
    });
  });
}
