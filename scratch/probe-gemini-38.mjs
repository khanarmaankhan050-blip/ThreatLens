/**
 * Focused probe: gemini-3.8-flash variants + retry on 503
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
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      const eq = trimmed.indexOf("=");
      if (eq < 0) continue;
      env[trimmed.slice(0, eq).trim()] = trimmed.slice(eq + 1).trim().replace(/^["']|["']$/g, "");
    }
    return env;
  } catch { return {}; }
}

const env = loadEnv(resolve(__dirname, "../.env.local"));
const GEMINI_API_KEY = env["GEMINI_API_KEY"] ?? "";
if (!GEMINI_API_KEY) { console.log("FAIL: no key"); process.exit(1); }

const { GoogleGenAI } = await import("@google/genai");
const ai = new GoogleGenAI({ apiKey: GEMINI_API_KEY });

const PROBE_PROMPT = `Respond ONLY with JSON: {"verdict":"phishing","confidence":95,"categories":["credential_theft"],"reasoning":"Probe test only.","indicators":["test"]}`;

const MODELS_TO_TRY = [
  "gemini-3.8-flash",
  "gemini-3.8-flash-latest",
  "models/gemini-3.8-flash",
  "gemini-3.8-flash-001",
  "gemini-3.8-flash-exp",
];

async function tryModel(model, attempts = 3) {
  for (let i = 0; i < attempts; i++) {
    if (i > 0) {
      console.log(`   Retry ${i}/${attempts - 1} after 3s...`);
      await new Promise(r => setTimeout(r, 3000));
    }
    try {
      const res = await ai.models.generateContent({
        model,
        contents: PROBE_PROMPT,
        config: { temperature: 0, maxOutputTokens: 128 },
      });
      return { ok: true, text: res.text ?? "", error: null };
    } catch (err) {
      const msg = err?.message ?? "";
      const statusMatch = msg.match(/\b(4\d\d|5\d\d)\b/);
      const status = statusMatch ? parseInt(statusMatch[1]) : 0;
      if (status === 503 && i < attempts - 1) {
        console.log(`   HTTP 503 (overloaded), will retry...`);
        continue;
      }
      return { ok: false, text: null, error: msg.replace(/\n/g," ").slice(0, 250) };
    }
  }
}

console.log("\n=== gemini-3.8-flash VARIANT PROBE (with retry on 503) ===\n");

let winner = null;

for (const model of MODELS_TO_TRY) {
  console.log(`\nTrying: ${model}`);
  const result = await tryModel(model, 3);
  if (result.ok) {
    console.log(`✅ RESPONDED — text: ${result.text?.slice(0, 120)}`);
    // Try parse
    try {
      const cleaned = result.text.replace(/^```(?:json)?\s*/i,"").replace(/\s*```\s*$/i,"").trim();
      const parsed = JSON.parse(cleaned);
      console.log(`✅ PARSED — verdict=${parsed.verdict}, confidence=${parsed.confidence}`);
      winner = { model, parsed };
      break; // stop at first working model
    } catch(e) {
      console.log(`⚠️  Not valid JSON — ${result.text?.slice(0,80)}`);
      if (!winner) winner = { model, parsed: null };
    }
  } else {
    const status = result.error?.match(/\b(4\d\d|5\d\d)\b/)?.[1] ?? "??";
    console.log(`❌ HTTP ${status} — ${result.error?.slice(0, 150)}`);
  }
}

console.log("\n=== SUMMARY ===");
if (winner) {
  console.log(`Working model: "${winner.model}"`);
  if (winner.parsed) {
    console.log(`Response parses correctly ✅`);
    console.log(`Gemini verdict for probe phishing email: "${winner.parsed.verdict}" (confidence: ${winner.parsed.confidence}%)`);
  }
  console.log(`\nUpdate gemini-ai.ts: const MODEL = "${winner.model}";`);
} else {
  console.log("No variant worked in this run.");
  console.log("gemini-3.8-flash is the correct model but may be temporarily overloaded (HTTP 503).");
  console.log("Recommendation: update MODEL constant and add 503 retry logic in gemini-ai.ts.");
}
