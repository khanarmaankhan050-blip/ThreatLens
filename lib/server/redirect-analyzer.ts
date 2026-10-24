import { validateUrlForFetching, isPrivateIP } from "./ssrf-guard";

export interface RedirectHop {
  url: string;
  status_code: number;
  timestamp: string;
}

export interface RedirectResult {
  chain: RedirectHop[];
  final_url: string;
  error: string | null;
}

const MAX_REDIRECTS = 5;
const FETCH_TIMEOUT_MS = 8000;

export async function analyzeRedirects(startUrl: string): Promise<RedirectResult> {
  const chain: RedirectHop[] = [];
  let currentUrl = startUrl;

  for (let i = 0; i < MAX_REDIRECTS; i++) {
    // SSRF check on current URL before fetching
    const ssrfCheck = await validateUrlForFetching(currentUrl);
    if (!ssrfCheck.safe) {
      return {
        chain,
        final_url: chain.length > 0 ? chain[chain.length - 1].url : startUrl,
        error: `SSRF blocked at hop ${i + 1}: ${ssrfCheck.reason}`,
      };
    }

    let response: Response;
    try {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);

      response = await fetch(currentUrl, {
        method: "HEAD",
        redirect: "manual", // Don't auto-follow — we track each hop
        signal: controller.signal,
        headers: {
          "User-Agent": "CyberAnalyzer/1.0 (threat-intelligence-scanner)",
        },
      });
      clearTimeout(timeoutId);
    } catch (err) {
      return {
        chain,
        final_url: currentUrl,
        error: err instanceof Error ? err.message : "Fetch error",
      };
    }

    chain.push({
      url: currentUrl,
      status_code: response.status,
      timestamp: new Date().toISOString(),
    });

    // Check for redirect
    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get("location");
      if (!location) break;

      // Resolve relative URLs
      try {
        const nextUrl = new URL(location, currentUrl).toString();

        // SSRF check the redirect destination
        const nextCheck = await validateUrlForFetching(nextUrl);
        if (!nextCheck.safe) {
          return {
            chain,
            final_url: currentUrl,
            error: `Redirect blocked: ${nextCheck.reason}`,
          };
        }

        currentUrl = nextUrl;
      } catch {
        break;
      }
    } else {
      // Not a redirect — we've reached the final destination
      break;
    }
  }

  return {
    chain,
    final_url: currentUrl,
    error: null,
  };
}
