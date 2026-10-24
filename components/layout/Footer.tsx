import Link from "next/link";
import { Shield } from "lucide-react";

export function Footer() {
  return (
    <footer
      className="border-t mt-auto"
      style={{
        backgroundColor: "rgba(2, 8, 23, 0.95)",
        borderColor: "rgba(6, 182, 212, 0.12)",
      }}
    >
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-6">
        <div className="flex flex-col sm:flex-row items-center justify-between gap-4">
          <div className="flex items-center gap-2">
            <Shield className="w-4 h-4" style={{ color: "#06b6d4" }} />
            <span className="font-semibold text-sm text-white">
              Threat<span style={{ color: "#06b6d4" }}>Lens</span>
            </span>
          </div>

          <div className="flex items-center gap-4 text-xs text-slate-500">
            <Link href="/privacy" className="hover:text-slate-300 transition-colors">Privacy</Link>
            <Link href="/status" className="hover:text-slate-300 transition-colors">API Status</Link>
            <Link href="/history" className="hover:text-slate-300 transition-colors">History</Link>
          </div>

          <p className="text-xs text-slate-600">
            Evidence-based. Never fabricated.
          </p>
        </div>
      </div>
    </footer>
  );
}
