const {GoogleGenAI} = require('@google/genai');
const key = process.env.GEMINI_API_KEY;
console.log('KEY len:', key ? key.length : 'MISSING');

const ai = new GoogleGenAI({apiKey: key});
const modelsToTry = [
  'gemini-3.8-flash',
  'gemini-flash-latest',
  'gemini-3.5-flash',
  'gemini-3.1-flash-lite',
  'gemini-3-flash-preview',
];

async function tryModels() {
  for (const model of modelsToTry) {
    try {
      const r = await ai.models.generateContent({model, contents:'Reply with OK'});
      console.log('WORKS:', model, '| response:', (r.text || '').trim().slice(0, 30));
      return;
    } catch(e) {
      const msg = (e.message || '').slice(0, 150);
      const code = (msg.match(/"code":(\d+)/) || [])[1] || '?';
      console.log('FAIL HTTP=' + code + ':', model);
    }
  }
  console.log('ALL MODELS FAILED');
}

tryModels();
