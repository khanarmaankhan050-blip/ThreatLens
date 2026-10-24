// EmailRep integration
// Official docs: https://emailrep.io/docs

import {
  IntegrationResult,
  notConfigured,
  timeoutResult,
  errorResult,
  handleHttpStatus,
  fetchWithTimeout,
} from "./base";

export async function analyzeWithEmailRep(
  email: string,
  apiKey: string | undefined
): Promise<IntegrationResult> {
  if (!apiKey) return notConfigured("EmailRep", email, "email");

  const encodedEmail = encodeURIComponent(email);
  const headers: Record<string, string> = {
    "User-Agent": "CyberAnalyzer/1.0",
    Accept: "application/json",
    Key: apiKey,
  };

  let res: Response;
  try {
    res = await fetchWithTimeout(
      `https://emailrep.io/${encodedEmail}`,
      { headers },
      10000
    );
  } catch (err) {
    if (err instanceof Error && err.name === "AbortError") {
      return timeoutResult("EmailRep", email, "email");
    }
    return errorResult("EmailRep", email, "email", "ERROR", "Network error");
  }

  const httpErr = handleHttpStatus(res.status, "EmailRep", email, "email");
  if (httpErr) return httpErr;

  if (!res.ok) {
    return errorResult("EmailRep", email, "email", "API_ERROR", `HTTP ${res.status}`);
  }

  let data: Record<string, unknown>;
  try {
    data = await res.json() as Record<string, unknown>;
  } catch {
    return errorResult("EmailRep", email, "email", "API_ERROR", "Invalid JSON response");
  }

  const reputation = data?.reputation as string | undefined;
  const suspicious = Boolean(data?.suspicious);
  const references = data?.references as number ?? 0;
  const details = data?.details as Record<string, unknown> | undefined;

  const disposable = Boolean(details?.disposable);
  const freeProvider = Boolean(details?.free_provider);
  const domainReputation = details?.domain_reputation as string | undefined;
  const profiles = details?.profiles as string[] | undefined;
  const maliciousActivity = Boolean(details?.malicious_activity);
  const blacklisted = Boolean(details?.blacklisted);

  let finding: IntegrationResult["finding"] = "clean";
  let severity: IntegrationResult["severity"] = "none";

  if (maliciousActivity || blacklisted) {
    finding = "malicious";
    severity = "high";
  } else if (suspicious) {
    finding = "suspicious";
    severity = "low";
  }

  return {
    source: "EmailRep",
    status: "ANALYZED",
    checked_at: new Date().toISOString(),
    indicator: email,
    indicator_type: "email",
    finding,
    severity,
    raw_summary: {
      reputation: reputation ?? null,
      suspicious,
      references,
      // IMPORTANT: disposable / free_provider are contextual indicators ONLY
      // Never conclude "scam" from these alone
      disposable,
      free_provider: freeProvider,
      domain_reputation: domainReputation ?? null,
      profiles: profiles ?? [],
      malicious_activity: maliciousActivity,
      blacklisted,
      note: disposable
        ? "Disposable email detected. This is a contextual indicator, not proof of malicious intent."
        : null,
    },
    technical_details: null,
    confidence: null,
    error: null,
  };
}
