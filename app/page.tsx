import { AnalyzerCard } from "@/components/analyzer/AnalyzerCard";

export default function HomePage() {
  return (
    <div className="grid-bg" style={{ minHeight: "100vh", backgroundColor: "#020817" }}>
      <div className="max-w-4xl mx-auto px-4 sm:px-6 lg:px-8">
        {/* Hero */}
        <div className="text-center pt-16 pb-10">
          {/* Badge */}
          <div className="inline-flex items-center gap-2 mb-6">
            <span
              className="px-4 py-1.5 rounded-full text-xs font-semibold tracking-wide"
              style={{
                backgroundColor: "rgba(6,182,212,0.1)",
                border: "1px solid rgba(6,182,212,0.25)",
                color: "#06b6d4",
              }}
            >
              Multi-Source Risk Analysis
            </span>
          </div>

          {/* Heading */}
          <h1 className="text-4xl sm:text-5xl lg:text-6xl font-bold text-white mb-5 leading-tight">
            Analyze Before{" "}
            <span
              style={{
                background: "linear-gradient(135deg, #06b6d4, #3b82f6)",
                WebkitBackgroundClip: "text",
                WebkitTextFillColor: "transparent",
                backgroundClip: "text",
              }}
            >
              You Trust
            </span>
          </h1>

          {/* Description */}
          <p className="text-lg text-slate-400 max-w-xl mx-auto">
            Evidence-based analysis for suspicious URLs, IP addresses and email messages.
          </p>
        </div>

        {/* Analyzer */}
        <div className="pb-16">
          <AnalyzerCard />
        </div>
      </div>
    </div>
  );
}
