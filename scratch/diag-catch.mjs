// Minimal diagnostic: does try/catch in async function catch promise rejections?
// This is a vanilla Node.js test with no Vitest involved.

async function mockFn() {
  return Promise.reject(new Error("ECONNRESET test error"));
}

async function analyzeWithGemini() {
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const result = await mockFn();
      return { status: "OK", result };
    } catch (err) {
      console.log(`Caught on attempt ${attempt}:`, err.message);
      return { status: "ERROR", message: err.message };
    }
  }
}

const r = await analyzeWithGemini();
console.log("Result:", JSON.stringify(r));
