export default function PrivacyPage() {
  return (
    <div className="grid-bg" style={{ minHeight: "100vh", backgroundColor: "#020817" }}>
      <div style={{ maxWidth: "720px", margin: "0 auto", padding: "40px 16px" }}>
        <h1 style={{ fontSize: "24px", fontWeight: "700", color: "#f1f5f9", marginBottom: "4px" }}>Privacy & Data</h1>
        <p style={{ fontSize: "13px", color: "#64748b", marginBottom: "32px" }}>How ThreatLens handles your submitted data</p>

        <div style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
          <Section title="What you submit">
            <p style={bodyStyle}>
              When you submit an indicator (URL, IP address, or email message), ThreatLens analyzes it using
              multiple third-party threat intelligence APIs. The submitted content may be sent to those external services.
            </p>
          </Section>

          <Section title="Which external services receive your data">
            <p style={{ ...bodyStyle, marginBottom: "12px" }}>
              Depending on which API keys are configured, submitted indicators may be sent to:
            </p>
            <ul style={{ display: "flex", flexDirection: "column", gap: "6px" }}>
              {[
                ["VirusTotal", "https://www.virustotal.com/gui/help/privacy-policy"],
                ["Google Safe Browsing", "https://policies.google.com/privacy"],
                ["URLhaus (abuse.ch)", "https://abuse.ch/privacy-policy/"],
                ["AbuseIPDB", "https://www.abuseipdb.com/legal"],
              ].map(([name, url]) => (
                <li key={name} style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                  <span style={{ width: "6px", height: "6px", borderRadius: "50%", backgroundColor: "#06b6d4", flexShrink: 0 }} />
                  <a href={url} target="_blank" rel="noopener noreferrer" style={{ ...bodyStyle, color: "#94a3b8", textDecoration: "underline" }}>
                    {name}
                  </a>
                </li>
              ))}
            </ul>
            <p style={{ ...bodyStyle, marginTop: "10px", color: "#475569" }}>
              Sources without configured API keys are not contacted. You can check which sources are active on the{" "}
              <a href="/status" style={{ color: "#06b6d4" }}>API Status</a> page.
            </p>
          </Section>

          <Section title="Email message analysis — important notice">
            <div style={{ backgroundColor: "rgba(245,158,11,0.06)", border: "1px solid rgba(245,158,11,0.2)", borderRadius: "8px", padding: "14px 16px" }}>
              <p style={{ fontSize: "13px", color: "#f59e0b", fontWeight: "600", marginBottom: "8px" }}>⚠️ Before submitting a full email message:</p>
              <ul style={{ display: "flex", flexDirection: "column", gap: "4px" }}>
                {[
                  "URLs and IP addresses extracted from the email may be sent to external APIs",
                  "Email body text is not sent to external services — only extracted indicators are",
                  "Do not submit emails containing highly sensitive or confidential personal information",
                  "Use redacted test emails when evaluating the tool",
                ].map((item, i) => (
                  <li key={i} style={{ fontSize: "13px", color: "#94a3b8" }}>• {item}</li>
                ))}
              </ul>
            </div>
          </Section>

          <Section title="What we store">
            <ul style={{ display: "flex", flexDirection: "column", gap: "4px" }}>
              {[
                "The submitted indicator (URL, IP address, or truncated email message reference)",
                "Analysis timestamp",
                "Threat scores and risk level",
                "Per-source result summaries",
                "Evidence items used to calculate the score",
              ].map((item, i) => <li key={i} style={{ fontSize: "13px", color: "#94a3b8" }}>✓ {item}</li>)}
            </ul>
            <p style={{ ...bodyStyle, marginTop: "10px" }}>
              <strong style={{ color: "#e2e8f0" }}>Not stored:</strong> raw email body text, API keys, passwords, or any authentication credentials.
            </p>
          </Section>

          <Section title="How to delete your data">
            <p style={bodyStyle}>
              Visit the <a href="/history" style={{ color: "#06b6d4" }}>History</a> page to delete individual records,
              or go to <a href="/settings" style={{ color: "#06b6d4" }}>Settings</a> → History Controls → &ldquo;Clear All History&rdquo;
              to permanently delete all stored analysis records.
            </p>
          </Section>

          <Section title="API key security">
            <p style={bodyStyle}>
              API keys are stored exclusively as server-side environment variables.
              They are never included in API responses, never embedded in frontend JavaScript,
              and never sent to the browser. Analysis results do not contain or reveal API key values.
            </p>
          </Section>

          <Section title="SSRF protection">
            <p style={bodyStyle}>
              ThreatLens blocks all outbound requests to private IP ranges, loopback addresses,
              cloud metadata endpoints, and internal network resources.
              User-submitted URLs and IP addresses cannot be used to probe internal infrastructure.
            </p>
          </Section>

          <Section title="Evidence integrity">
            <p style={bodyStyle}>
              All security findings come exclusively from actual threat intelligence API responses,
              DNS lookups, TLS certificate inspections, or email header parsing.
              Missing data is shown as &ldquo;Insufficient Evidence&rdquo; or &ldquo;Source Unavailable&rdquo; — never silently converted to SAFE or MALICIOUS.
              No AI model is used to invent security verdicts.
            </p>
          </Section>
        </div>
      </div>
    </div>
  );
}

const bodyStyle: React.CSSProperties = { fontSize: "14px", color: "#94a3b8", lineHeight: "1.6" };

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div style={{ backgroundColor: "rgba(15,23,42,0.8)", border: "1px solid rgba(6,182,212,0.1)", borderRadius: "12px", padding: "20px 24px" }}>
      <h2 style={{ fontSize: "15px", fontWeight: "600", color: "#e2e8f0", marginBottom: "12px" }}>{title}</h2>
      {children}
    </div>
  );
}
