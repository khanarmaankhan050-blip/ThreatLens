/**
 * Model discovery probe — lists available models and tests the recommended one
 */
import { readFileSync } from "fs";
import { resolve, dirname } from "path";
import { fileURLToPath } from "url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const envPath = resolve(__dirname, "../.env.local");

function loadEnv(filePath) {
  try {
    const raw = readFileSync(filePath, "utf-8");
    const env = {};
    for (const line of raw.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      const eq = trimmed.indexOf("=");
      if (eq < 0) continue;
      const key = trimmed.slice(0, eq).trim();
      const val = trimmed.slice(eq + 1).trim().replace(/^["']|["']$/g, "");
      env[key] = val;
    }
    return env;
  } catch { return {}; }
}

const env = loadEnv(envPath);
const GEMINI_API_KEY = env["GEMINI_API_KEY"] ?? "";

if (!GEMINI_API_KEY) { console.log("FAIL: no key"); process.exit(1); }

const { GoogleGenAI } = await import("@google/genai");
const ai = new GoogleGenAI({ apiKey: GEMINI_API_KEY });

// -----------------------------------------------------------------------
// 1. Try the recommended model from the error message
// -----------------------------------------------------------------------
const CANDIDATE_MODELS = [
  "gemini-3.8-flash",         // recommended in error message
  "gemini-2.5-flash",         // common alias
  "gemini-2.5-flash-preview-04-17", // specific preview
  "gemini-1.5-flash",         // older stable
  "gemini-1.5-flash-latest",  // latest alias
  "gemini-2.0-flash-lite",    // lite variant
];

const PROBE_PROMPT = `Respond ONLY with this exact JSON and nothing else:
{"verdict":"phishing","confidence":95,"categories":["test"],"reasoning":"Probe test","indicators":["test indicator"]}`;

console.log("\n=== MODEL AVAILABILITY PROBE ===\n");

let workingModel = null;

for (const model of CANDIDATE_MODELS) {
  process.stdout.write(`Testing ${model.padEnd(40)} ... `);
  try {
    const res = await ai.models.generateContent({
      model,
      contents: PROBE_PROMPT,
      config: { temperature: 0, maxOutputTokens: 128, responseMimeType: "application/json" },
    });
    const text = res.text ?? "";
    // Try to parse
    try {
      const parsed = JSON.parse(text.replace(/^```(?:json)?\s*/i,"").replace(/\s*```\s*$/i,"").trim());
      if (parsed.verdict) {
        console.log(`✅ WORKS — response: ${JSON.stringify(parsed).slice(0,80)}`);
        if (!workingModel) workingModel = model;
      } else {
        console.log(`⚠️  RESPONDED but unexpected JSON: ${text.slice(0,60)}`);
        if (!workingModel) workingModel = model;
      }
    } catch {
      console.log(`⚠️  RESPONDED but non-JSON: ${text.slice(0,60)}`);
      if (!workingModel) workingModel = model;
    }
  } catch (err) {
    const msg = err?.message ?? "";
    const statusMatch = msg.match(/\b(4\d\d|5\d\d)\b/);
    const status = statusMatch ? statusMatch[1] : "??";
    const shortMsg = msg.replace(/\n/g," ").slice(0,90);
    console.log(`❌ HTTP ${status} — ${shortMsg}`);
  }
}

console.log(`\n=== RECOMMENDATION ===`);
if (workingModel) {
  console.log(`Use model: "${workingModel}"`);
  console.log(`Update in: lib/server/integrations/gemini-ai.ts  (const MODEL = "${workingModel}")`);
} else {
  console.log(`No model worked — check API key permissions or quota`);
}
