// Quick Gemini diagnostic — prints sanitized error, never prints the key
import { GoogleGenAI } from "@google/genai";

const key = process.env.GEMINI_API_KEY;
if (!key || !key.trim()) {
  console.log("❌ GEMINI_API_KEY is empty or not set");
  process.exit(1);
}

console.log(`🔑 Key present: ${key.length} chars, starts with: ${key.slice(0, 7)}...`);

const ai = new GoogleGenAI({ apiKey: key });

try {
  const res = await ai.models.generateContent({
    model: "gemini-2.0-flash",
    contents: "Say hello in one word.",
    config: { maxOutputTokens: 10 },
  });
  console.log("✅ Gemini SUCCESS:", res.text);
} catch (err) {
  const msg = err instanceof Error ? err.message : String(err);
  // Extract HTTP code if present
  const codeMatch = msg.match(/"code"\s*:\s*(\d{3})/);
  const httpCode = codeMatch ? codeMatch[1] : "unknown";
  // Extract status if present  
  const statusMatch = msg.match(/"status"\s*:\s*"([^"]+)"/);
  const status = statusMatch ? statusMatch[1] : "unknown";
  console.log(`❌ Gemini FAILED — HTTP ${httpCode}, status: ${status}`);
  console.log(`   Error (first 200 chars): ${msg.slice(0, 200)}`);
}
