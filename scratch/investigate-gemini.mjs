/**
 * Gemini deep investigation — read-only, no file changes
 * Step 1: list models via API
 * Step 2: confirm gemini-3.8-flash capabilities
 * Step 3: minimal generateContent "Reply with OK"
 *
 * Uses PowerShell via child_process to avoid Node fetch timeout issues
 * confirmed in previous session. Key never printed.
 */

import { readFileSync } from "fs";
import { resolve, dirname } from "path";
import { fileURLToPath } from "url";
import { execSync } from "child_process";

const __dirname = dirname(fileURLToPath(import.meta.url));

function loadEnv(filePath) {
  try {
    const raw = readFileSync(filePath, "utf-8");
    const env = {};
    for (const line of raw.split(/\r?\n/)) {
      const t = line.trim();
      if (!t || t.startsWith("#")) continue;
      const eq = t.indexOf("=");
      if (eq < 0) continue;
      env[t.slice(0, eq).trim()] = t.slice(eq + 1).trim().replace(/^["']|["']$/g, "");
    }
    return env;
  } catch { return {}; }
}

const env = loadEnv(resolve(__dirname, "../.env.local"));
const KEY = env["GEMINI_API_KEY"] ?? "";

// ── CHECK 1: key present ────────────────────────────────────────────────────
console.log("\n╔══ CHECK 1: API KEY LOADED ══════════════════════════════╗");
if (!KEY) {
  console.log("║  RESULT: FAIL — GEMINI_API_KEY missing or empty        ║");
  process.exit(1);
}
console.log(`║  RESULT: PASS`);
console.log(`║  length = ${KEY.length}  prefix = ${KEY.slice(0, 8)}...  (key hidden)`);

// ── Helper: run a PowerShell command and return stdout ──────────────────────
function ps(script, timeoutMs = 20000) {
  // Escape double-quotes for safe embedding
  const escaped = script.replace(/"/g, '\\"');
  try {
    const out = execSync(
      `powershell -NoProfile -NonInteractive -Command "${escaped}"`,
      { timeout: timeoutMs, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }
    );
    return { ok: true, output: out };
  } catch (e) {
    return { ok: false, output: (e.stdout ?? "") + (e.stderr ?? ""), error: e.message };
  }
}

// ── Helper: call Gemini REST via PowerShell Invoke-RestMethod ───────────────
function geminiGet(path) {
  // path is e.g. /v1beta/models   (key appended inside PS)
  const script = `
$ProgressPreference = 'SilentlyContinue'
$key = '${KEY}'
$url = "https://generativelanguage.googleapis.com${path}?key=$key"
try {
  $r = Invoke-RestMethod -Uri $url -Method GET -TimeoutSec 20 -ErrorAction Stop
  $json = $r | ConvertTo-Json -Depth 6 -Compress
  Write-Output "HTTP_OK"
  Write-Output $json
} catch [System.Net.WebException] {
  $code = [int]$_.Exception.Response.StatusCode
  try { $body = (New-Object System.IO.StreamReader($_.Exception.Response.GetResponseStream())).ReadToEnd() } catch { $body = '' }
  Write-Output "HTTP_ERR:$code"
  Write-Output $body
} catch {
  Write-Output "EXCEPTION:$($_.Exception.Message)"
}`;
  return ps(script, 25000);
}

function geminiPost(model, bodyJson) {
  // bodyJson must be single-line, no embedded single quotes
  const escaped_body = bodyJson.replace(/'/g, "''");
  const script = `
$ProgressPreference = 'SilentlyContinue'
$key = '${KEY}'
$url = "https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent?key=$key"
$body = '${escaped_body}'
try {
  $r = Invoke-RestMethod -Uri $url -Method POST -Body $body -ContentType 'application/json' -TimeoutSec 25 -ErrorAction Stop
  $json = $r | ConvertTo-Json -Depth 8 -Compress
  Write-Output "HTTP_OK"
  Write-Output $json
} catch [System.Net.WebException] {
  $code = [int]$_.Exception.Response.StatusCode
  try { $body2 = (New-Object System.IO.StreamReader($_.Exception.Response.GetResponseStream())).ReadToEnd() } catch { $body2 = '' }
  Write-Output "HTTP_ERR:$code"
  Write-Output $body2
} catch {
  Write-Output "EXCEPTION:$($_.Exception.Message)"
}`;
  return ps(script, 30000);
}

// ── CHECK 2 & 3: List models ────────────────────────────────────────────────
console.log("\n╔══ CHECK 2: MODEL LIST ENDPOINT (/v1beta/models) ════════╗");
const listRes = geminiGet("/v1beta/models");

let models = [];
let listStatus = "UNKNOWN";

if (!listRes.ok) {
  console.log("║  RESULT: FAIL — PowerShell execution error");
  console.log("║ ", listRes.error?.slice(0, 120));
} else {
  const lines = listRes.output.trim().split(/\r?\n/);
  const firstLine = lines[0] ?? "";

  if (firstLine.startsWith("HTTP_OK")) {
    listStatus = "200";
    const jsonStr = lines.slice(1).join("\n");
    try {
      const parsed = JSON.parse(jsonStr);
      models = parsed.models ?? [];
      console.log(`║  RESULT: PASS — HTTP 200, ${models.length} model(s) returned`);
    } catch {
      console.log("║  RESULT: PARTIAL — HTTP 200 but JSON parse failed");
      console.log("║  Raw:", jsonStr.slice(0, 200));
    }
  } else if (firstLine.startsWith("HTTP_ERR:")) {
    listStatus = firstLine.replace("HTTP_ERR:", "");
    console.log(`║  RESULT: FAIL — HTTP ${listStatus}`);
    console.log("║  Body:", lines.slice(1).join(" ").slice(0, 200));
  } else {
    console.log("║  RESULT: FAIL — Exception:", firstLine.slice(0, 150));
  }
}

// ── CHECK 3: Confirm gemini-3.8-flash in model list ────────────────────────
console.log("\n╔══ CHECK 3: MODEL gemini-3.8-flash IN LIST ══════════════╗");
const TARGET = "gemini-3.8-flash";

if (models.length === 0) {
  console.log(`║  RESULT: UNVERIFIABLE — model list empty or call failed`);

  // Still print all model names if we have partial output
  if (listRes.output?.length > 0) {
    const flashModels = listRes.output.split(/\r?\n/).filter(l =>
      l.toLowerCase().includes("flash") || l.toLowerCase().includes("gemini")
    ).slice(0, 20);
    if (flashModels.length) {
      console.log("║  Lines containing 'gemini' or 'flash':");
      flashModels.forEach(l => console.log("║   ", l.trim().slice(0, 100)));
    }
  }
} else {
  // Print all model names
  console.log(`║  All models returned by API (${models.length} total):`);
  for (const m of models) {
    const name = m.name ?? m.id ?? JSON.stringify(m).slice(0, 60);
    const methods = Array.isArray(m.supportedGenerationMethods) ? m.supportedGenerationMethods.join(", ") : "?";
    console.log(`║    ${name.padEnd(52)} [${methods}]`);
  }

  // Look for target
  const match = models.find(m =>
    (m.name ?? "").includes(TARGET) || (m.id ?? "").includes(TARGET)
  );
  if (match) {
    const methods = match.supportedGenerationMethods ?? [];
    const supportsGenerate = methods.includes("generateContent");
    console.log(`║`);
    console.log(`║  Found: ${match.name}`);
    console.log(`║  Supports generateContent: ${supportsGenerate ? "YES ✅" : "NO ❌"}`);
    console.log(`║  RESULT: ${supportsGenerate ? "PASS" : "FAIL"}`);
  } else {
    // Show all flash-related models
    const flashModels = models.filter(m =>
      (m.name ?? "").toLowerCase().includes("flash") ||
      (m.name ?? "").toLowerCase().includes("3.8")
    );
    console.log(`║  '${TARGET}' NOT found in model list`);
    if (flashModels.length) {
      console.log(`║  Flash-related models available:`);
      flashModels.forEach(m => console.log(`║    ${m.name}`));
    }
    console.log(`║  RESULT: FAIL — model not present under this API key`);
  }
}

// ── CHECK 4: Minimal generateContent call ──────────────────────────────────
console.log(`\n╔══ CHECK 4: LIVE generateContent ("Reply with OK") ══════╗`);
console.log(`║  Model: ${TARGET}`);
const genBody = JSON.stringify({
  contents: [{ parts: [{ text: "Reply with just the word OK and nothing else." }] }],
  generationConfig: { temperature: 0, maxOutputTokens: 10 }
});

const genRes = geminiPost(TARGET, genBody);
let genStatus = "UNKNOWN";
let genText = null;

if (!genRes.ok) {
  console.log("║  RESULT: FAIL — PowerShell execution error");
  console.log("║ ", genRes.error?.slice(0, 150));
} else {
  const lines = genRes.output.trim().split(/\r?\n/);
  const firstLine = lines[0] ?? "";

  if (firstLine.startsWith("HTTP_OK")) {
    genStatus = "200";
    const jsonStr = lines.slice(1).join("\n");
    try {
      const parsed = JSON.parse(jsonStr);
      // Extract text from candidates
      genText = parsed?.candidates?.[0]?.content?.parts?.[0]?.text ?? null;
      console.log(`║  RESULT: PASS — HTTP 200`);
      console.log(`║  Response text: "${genText?.trim() ?? "(empty)"}"`);
    } catch {
      console.log("║  RESULT: PARTIAL — HTTP 200 but parse failed");
      console.log("║  Raw:", jsonStr.slice(0, 200));
    }
  } else if (firstLine.startsWith("HTTP_ERR:")) {
    genStatus = firstLine.replace("HTTP_ERR:", "");
    const body = lines.slice(1).join(" ");

    // Parse error type
    let errorType = "UNKNOWN";
    let errorMsg = body.slice(0, 250);
    if (genStatus === "401" || genStatus === "403") errorType = "AUTH_ERROR";
    else if (genStatus === "404") errorType = "MODEL_NOT_FOUND";
    else if (genStatus === "429") errorType = "QUOTA/RATE_LIMIT";
    else if (genStatus === "503") errorType = "SERVER_OVERLOADED";
    else if (parseInt(genStatus) >= 500) errorType = "SERVER_ERROR";

    // Extract message from JSON body if possible
    try {
      const bodyParsed = JSON.parse(body);
      errorMsg = bodyParsed?.error?.message ?? errorMsg;
    } catch { /* keep raw */ }

    console.log(`║  RESULT: FAIL`);
    console.log(`║  HTTP Status : ${genStatus}`);
    console.log(`║  Error type  : ${errorType}`);
    console.log(`║  Error msg   : ${errorMsg.slice(0, 200)}`);
  } else if (firstLine.startsWith("EXCEPTION:")) {
    console.log("║  RESULT: FAIL — Network/exception error");
    console.log("║ ", firstLine.slice(0, 200));
  } else {
    console.log("║  RESULT: FAIL — Unexpected output:", firstLine.slice(0, 100));
  }
}

// ── Final summary ────────────────────────────────────────────────────────────
console.log(`
╔══ SUMMARY ═══════════════════════════════════════════════╗
║  CHECK 1 — API key loaded        : ${KEY ? "PASS ✅" : "FAIL ❌"}
║  CHECK 2 — Model list endpoint   : ${listStatus === "200" ? "PASS ✅ (HTTP 200)" : `FAIL ❌ (HTTP ${listStatus})`}
║  CHECK 3 — gemini-3.8-flash found: ${models.length === 0 ? "UNVERIFIABLE" : (models.find(m => (m.name ?? "").includes(TARGET)) ? "PASS ✅" : "FAIL ❌ (not in list)")}
║  CHECK 4 — generateContent live  : ${genStatus === "200" ? "PASS ✅ (HTTP 200)" : `FAIL ❌ (HTTP ${genStatus})`}
╚══════════════════════════════════════════════════════════╝`);
