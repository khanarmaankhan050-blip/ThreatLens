/**
 * Gemini API probe using raw fetch + AbortController for reliable timeout.
 * SDK's generateContent wrapper can hang silently — raw fetch gives real control.
 */
import { readFileSync } from "fs";
import { resolve, dirname } from "path";
import { fileURLToPath } from "url";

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
const GEMINI_API_KEY = env["GEMINI_API_KEY"] ?? "";

// CHECK 1
console.log("\n=== CHECK 1: API KEY LOADED ===");
if (!GEMINI_API_KEY) { console.log("RESULT: FAIL"); process.exit(1); }
console.log(`RESULT: PASS — length=${GEMINI_API_KEY.length}, prefix=${GEMINI_API_KEY.slice(0,8)}... (hidden)`);

// Raw Gemini API call via fetch with hard 10s timeout
async function callGemini(model, prompt, timeoutMs = 10000) {
  const url = `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent?key=${GEMINI_API_KEY}`;
  
  const body = JSON.stringify({
    contents: [{ parts: [{ text: prompt }] }],
    generationConfig: {
      temperature: 0.1,
      maxOutputTokens: 256,
      responseMimeType: "application/json",
    },
  });

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body,
      signal: controller.signal,
    });
    clearTimeout(timer);
    const json = await res.json();
    return { status: res.status, ok: res.ok, json };
  } catch (err) {
    clearTimeout(timer);
    if (err.name === "AbortError") return { status: 0, ok: false, error: "TIMEOUT (10s)" };
    return { status: 0, ok: false, error: err.message };
  }
}

const SIMPLE_PROBE = `Respond ONLY with this exact JSON object, nothing else:
{"verdict":"phishing","confidence":95,"categories":["credential_theft"],"reasoning":"Test probe.","indicators":["test"]}`;

const MODEL = "gemini-3.8-flash";

console.log(`\n=== CHECK 3: LIVE API CALL (model: ${MODEL}, raw fetch, 10s timeout) ===`);

const MAX_ATTEMPTS = 4;
const DELAYS = [0, 5000, 10000, 15000];
let result = null;

for (let i = 0; i < MAX_ATTEMPTS; i++) {
  if (DELAYS[i] > 0) {
    console.log(`  Waiting ${DELAYS[i]/1000}s before retry ${i}/${MAX_ATTEMPTS-1}...`);
    await new Promise(r => setTimeout(r, DELAYS[i]));
  }
  process.stdout.write(`  Attempt ${i+1}: `);
  result = await callGemini(MODEL, SIMPLE_PROBE, 10000);
  if (result.error) {
    console.log(`${result.error}`);
    break; // non-503 errors don't benefit from retry
  }
  console.log(`HTTP ${result.status}`);
  if (result.status === 503) {
    console.log(`    (overloaded, retrying...)`);
    if (i < MAX_ATTEMPTS - 1) continue;
  }
  break;
}

// CHECK 3 result
if (!result || !result.ok) {
  console.log(`\nRESULT: FAIL`);
  if (result?.error) console.log(`  Error: ${result.error}`);
  else if (result?.json?.error) {
    console.log(`  HTTP ${result.status}: ${result.json.error.message?.slice(0,200)}`);
  }
} else {
  console.log(`\nRESULT: PASS — HTTP ${result.status}`);
  console.log(`  Raw JSON keys: ${Object.keys(result.json).join(", ")}`);
}

// CHECK 4 — model name valid
console.log(`\n=== CHECK 4: MODEL NAME VALID (${MODEL}) ===`);
if (result?.ok) {
  console.log("RESULT: PASS");
} else if (result?.status === 404) {
  console.log("RESULT: FAIL — model not found (404)");
} else if (result?.status === 503) {
  console.log("RESULT: FAIL (TEMPORARY) — model exists but server overloaded (503). Try again later.");
} else if (result?.status === 401 || result?.status === 403) {
  console.log(`RESULT: FAIL — authentication error (${result.status})`);
} else if (result?.error === "TIMEOUT (10s)") {
  console.log("RESULT: FAIL — request timed out (network issue or server not responding)");
} else {
  console.log(`RESULT: UNKNOWN — HTTP ${result?.status}`);
}

// CHECK 5 — parse
console.log("\n=== CHECK 5: RESPONSE PARSEABLE ===");
if (!result?.ok) {
  console.log("RESULT: FAIL — no successful response to parse");
} else {
  try {
    const candidates = result.json?.candidates;
    if (!candidates?.length) {
      console.log("RESULT: FAIL — no candidates in response");
      console.log(`  Response: ${JSON.stringify(result.json).slice(0,200)}`);
    } else {
      const rawText = candidates[0]?.content?.parts?.[0]?.text ?? "";
      console.log(`  Raw text (first 300): ${rawText.slice(0,300)}`);

      const cleaned = rawText.replace(/^```(?:json)?\s*/i,"").replace(/\s*```\s*$/i,"").trim();
      const parsed = JSON.parse(cleaned);
      const VALID = ["phishing","suspicious","legitimate","uncertain"];

      const checks = {
        "verdict (string)":    typeof parsed.verdict === "string",
        "verdict (valid)":     VALID.includes(parsed.verdict),
        "confidence (number)": typeof parsed.confidence === "number",
        "categories (array)":  Array.isArray(parsed.categories),
        "reasoning (string)":  typeof parsed.reasoning === "string",
        "indicators (array)":  Array.isArray(parsed.indicators),
      };

      let pass = true;
      for (const [k, v] of Object.entries(checks)) {
        console.log(`  ${v?"✅":"❌"} ${k}`);
        if (!v) pass = false;
      }
      console.log(`\nRESULT: ${pass ? "PASS" : "FAIL"}`);

      // CHECK 6 — sanity
      console.log("\n=== CHECK 6: SANITY (obvious phishing email) ===");
      console.log(`  Gemini verdict: "${parsed.verdict}" (confidence: ${parsed.confidence}%)`);
      console.log(`  Reasoning: "${parsed.reasoning?.slice(0,100)}"`);
      if (parsed.verdict === "phishing" || parsed.verdict === "suspicious") {
        console.log("RESULT: PASS — correctly identified as threat");
      } else {
        console.log(`RESULT: FAIL — returned "${parsed.verdict}" for obvious phishing`);
      }
    }
  } catch(e) {
    console.log(`RESULT: FAIL — parse error: ${e.message}`);
  }
}

console.log("\n=== PROBE COMPLETE ===\n");
