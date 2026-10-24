# CyberAnalyzer 🛡️

**Evidence-based threat intelligence platform for URLs, domains, IP addresses and emails.**

> "No evidence → No claim." — Every finding comes from actual API responses, never fabricated.

[![Deploy with Vercel](https://vercel.com/button)](https://vercel.com/new/clone?repository-url=https://github.com/YOUR_USERNAME/cyber-threat-analyzer&project-name=cyber-threat-analyzer&root-directory=frontend&env=DATABASE_URL,VIRUSTOTAL_API_KEY,GOOGLE_SAFE_BROWSING_API_KEY,PHISHTANK_APP_KEY,URLHAUS_AUTH_KEY,ABUSEIPDB_API_KEY,EMAILREP_API_KEY)

---

## Features

- 🔍 **URL Analysis** — DNS, TLS, redirect chain, VirusTotal, Google Safe Browsing, PhishTank, URLhaus
- 🌐 **Domain Analysis** — Full DNS records (A/AAAA/MX/NS/TXT/SPF/DMARC), TLS, VirusTotal
- 🖧 **IP Analysis** — AbuseIPDB, VirusTotal, reverse DNS
- 📧 **Email Address Analysis** — EmailRep, sender domain DNS
- 📨 **Full Email Message Analysis** — Header parsing, SPF/DKIM/DMARC extraction, Reply-To mismatch detection, link scanning
- 📊 **Deterministic Scoring** — Evidence-based SAFE/SUSPICIOUS/MALICIOUS percentages (always sum to 100%)
- 🔒 **SSRF Protection** — Blocks all private IPs, cloud metadata endpoints, internal hostnames
- 🗄️ **Analysis History** — Stored in PostgreSQL (Neon), user can delete records
- 📡 **API Status Page** — Real health checks for all 6 intelligence sources

---

## Architecture

```
frontend/                          ← Entire Vercel project
  app/
    api/
      analyze/[type]/route.ts      ← Main analysis engine (Node.js runtime)
      analysis/[id]/route.ts       ← Retrieve stored analysis
      history/route.ts             ← Analysis history list
      history/[id]/route.ts        ← Delete history item
      status/route.ts              ← API health checks
    page.tsx                       ← Homepage
    analysis/[id]/page.tsx         ← Result page
    history/page.tsx               ← History page
    status/page.tsx                ← API status page
    privacy/page.tsx               ← Privacy notice
  lib/
    server/
      ssrf-guard.ts                ← SSRF protection (blocks private IPs)
      dns-analyzer.ts              ← DNS A/AAAA/MX/NS/TXT/SPF/DMARC
      tls-analyzer.ts              ← TLS certificate inspection
      redirect-analyzer.ts         ← Safe HTTP redirect following
      email-header-parser.ts       ← RFC 2822 email header parsing
      db.ts                        ← Neon PostgreSQL database layer
      scoring/
        weights.ts                 ← ALL scoring weights centralized here
        engine.ts                  ← Deterministic score calculator
      integrations/
        virustotal.ts              ← VirusTotal API v3
        google-safe-browsing.ts    ← Google Safe Browsing API v4
        phishtank.ts               ← PhishTank URL checker
        urlhaus.ts                 ← URLhaus malware URL database
        abuseipdb.ts               ← AbuseIPDB IP reputation
        emailrep.ts                ← EmailRep email reputation
    api.ts                         ← Frontend API client (no keys)
    types.ts                       ← TypeScript types
    utils.ts                       ← Utility functions
  components/
    layout/Navbar.tsx
    layout/Footer.tsx
    analyzer/AnalyzerCard.tsx      ← Main input with tabs
    analyzer/AnalysisProgress.tsx  ← Animated progress stages
    results/ThreatScore.tsx        ← Donut chart score display
    results/SourceCard.tsx         ← Per-source evidence cards
    results/WhyThisResult.tsx      ← Evidence explanation
```

---

## Tech Stack

| Layer | Technology |
|-------|-----------|
| Framework | Next.js 15 (App Router) |
| Language | TypeScript |
| Styling | Tailwind CSS |
| Charts | Recharts |
| Animations | Framer Motion |
| Icons | Lucide React |
| Database | Neon (Serverless PostgreSQL) |
| Deployment | Vercel |

---

## Vercel Deployment (Recommended)

### 1. Set up Neon Database (free)

1. Go to [neon.tech](https://neon.tech) and create a free account
2. Create a new project
3. Copy the **connection string** (looks like `postgresql://user:pass@host/db?sslmode=require`)

### 2. Deploy to Vercel

1. Push this repo to GitHub
2. Go to [vercel.com](https://vercel.com) → **New Project**
3. Import your GitHub repository
4. **Root Directory**: set to `frontend`
5. **Framework Preset**: Next.js (auto-detected)
6. Add **Environment Variables** (all optional except DATABASE_URL):

| Variable | Required | Where to get |
|----------|----------|-------------|
| `DATABASE_URL` | ✅ Required | [neon.tech](https://neon.tech) — copy connection string |
| `VIRUSTOTAL_API_KEY` | Optional | [virustotal.com/gui/my-apikey](https://www.virustotal.com/gui/my-apikey) |
| `GOOGLE_SAFE_BROWSING_API_KEY` | Optional | Google Cloud Console → APIs → Safe Browsing |
| `PHISHTANK_APP_KEY` | Optional | [phishtank.com/api_register.php](https://www.phishtank.com/api_register.php) |
| `URLHAUS_AUTH_KEY` | Optional | [urlhaus.abuse.ch/api](https://urlhaus.abuse.ch/api/) |
| `ABUSEIPDB_API_KEY` | Optional | [abuseipdb.com/register](https://www.abuseipdb.com/register) |
| `EMAILREP_API_KEY` | Optional | [emailrep.io/key](https://emailrep.io/key) |

7. Click **Deploy**

> ℹ️ Sources without API keys are labeled **NOT CONFIGURED** in the UI — analysis continues with available sources.

---

## Local Development

```bash
# Clone and navigate to frontend
cd cyber-threat-analyzer/frontend

# Install dependencies
npm install

# Copy env example
cp .env.example .env.local

# Edit .env.local — add your DATABASE_URL and any API keys
# (Only DATABASE_URL is required for local dev)

# Run development server
npm run dev

# Open http://localhost:3000
```

---

## Scoring System

All weights are centralized in [`lib/server/scoring/weights.ts`](./lib/server/scoring/weights.ts):

| Evidence | Type | Weight |
|----------|------|--------|
| VirusTotal ≥3 malicious detections | Malicious | 40 pts |
| Google Safe Browsing match | Malicious | 50 pts |
| PhishTank verified phishing | Malicious | 50 pts |
| URLhaus malware URL | Malicious | 45 pts |
| AbuseIPDB score ≥50% | Malicious | 30 pts |
| SPF/DKIM/DMARC FAIL | Suspicious | 15 pts each |
| Reply-To domain mismatch | Suspicious | 15 pts |
| TLS invalid/expired | Suspicious | 20 pts |
| Google Safe Browsing no match | Benign | 15 pts |
| VirusTotal 0 detections | Benign | 20 pts |
| Valid TLS certificate | Benign | 10 pts |

**Risk levels** (based on malicious% + suspicious%×0.5):
- `LOW` — combined score < 20
- `MEDIUM` — ≥ 20
- `HIGH` — ≥ 40
- `CRITICAL` — ≥ 70

---

## Security

- 🔒 **SSRF Protection** — blocks 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, ::1, fc00::/7, and cloud metadata endpoints
- 🔑 **API Keys** — server-side environment variables only, never in browser
- 🛡️ **No stack traces** — errors are caught and sanitized before returning to user
- 🚦 **Rate limiting** — 10 requests/minute per IP on analysis endpoints
- 💉 **SQL injection protection** — parameterized queries via `@neondatabase/serverless`
- 🔀 **Redirect validation** — every redirect hop checked for SSRF before following

---

## Known Limitations

- Rate limits on all external APIs apply — analysis may be LIMITED quality if sources are throttled
- PhishTank anonymous access is heavily rate-limited — use an API key for reliable results
- URLhaus works without a key but add one for higher limits
- TLS inspection may fail for non-standard ports or connection-refused hosts
- Email analysis extracts up to 3 URLs for deep scanning to stay within timeout limits
- Vercel Hobby plan: 55s function timeout — complex email analyses may be slower

---

## Anti-Hallucination Policy

This application is built on a strict **"No Evidence → No Claim"** principle:

- ✅ Every finding comes from an actual API response, DNS lookup, TLS check, or email header
- ✅ Missing data is shown as "Insufficient Evidence" — never converted to SAFE or MALICIOUS
- ✅ Unavailable sources are labeled clearly — analysis proceeds without them
- ✅ No AI/LLM is used to determine security verdicts
- ✅ Scores always sum to exactly 100%
- ❌ Never fabricates vendor names, detections, or timestamps
- ❌ Never guesses domain age, WHOIS, or reputation
