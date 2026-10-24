"use client";
import { motion, AnimatePresence } from "framer-motion";
import { Check, Loader2, Wifi, Shield, Link2, Search, BarChart3, FileText } from "lucide-react";

export const ANALYSIS_STAGES = [
  { id: "validating", label: "Validating indicator", icon: Shield },
  { id: "dns", label: "Resolving DNS", icon: Wifi },
  { id: "tls", label: "Checking TLS certificate", icon: Link2 },
  { id: "threat-intel", label: "Querying threat intelligence", icon: Search },
  { id: "correlating", label: "Correlating evidence", icon: BarChart3 },
  { id: "scoring", label: "Calculating risk score", icon: BarChart3 },
  { id: "preparing", label: "Preparing report", icon: FileText },
] as const;

export type StageId = typeof ANALYSIS_STAGES[number]["id"];

interface AnalysisProgressProps {
  currentStage: number; // index 0..N, -1 = not started, N = all done
}

export function AnalysisProgress({ currentStage }: AnalysisProgressProps) {
  return (
    <div
      className="w-full max-w-md mx-auto rounded-2xl p-6"
      style={{ backgroundColor: "rgba(15, 23, 42, 0.9)", border: "1px solid rgba(6, 182, 212, 0.2)" }}
    >
      <div className="text-center mb-6">
        <p className="text-sm text-slate-400">Collecting evidence from threat intelligence sources...</p>
      </div>
      <div className="space-y-3">
        {ANALYSIS_STAGES.map((stage, index) => {
          const isDone = index < currentStage;
          const isActive = index === currentStage;
          const Icon = stage.icon;

          return (
            <motion.div
              key={stage.id}
              initial={{ opacity: 0, x: -10 }}
              animate={{ opacity: index <= currentStage ? 1 : 0.3, x: 0 }}
              transition={{ delay: index * 0.1 }}
              className="flex items-center gap-3"
            >
              <div
                className="w-7 h-7 rounded-full flex items-center justify-center flex-shrink-0"
                style={
                  isDone
                    ? { backgroundColor: "rgba(16, 185, 129, 0.2)", border: "1px solid rgba(16, 185, 129, 0.5)" }
                    : isActive
                    ? { backgroundColor: "rgba(6, 182, 212, 0.2)", border: "1px solid rgba(6, 182, 212, 0.5)" }
                    : { backgroundColor: "rgba(15, 23, 42, 0.5)", border: "1px solid rgba(100, 116, 139, 0.3)" }
                }
              >
                {isDone ? (
                  <Check className="w-3.5 h-3.5 text-green-400" />
                ) : isActive ? (
                  <Loader2 className="w-3.5 h-3.5 text-cyan-400 animate-spin" />
                ) : (
                  <Icon className="w-3.5 h-3.5 text-slate-600" />
                )}
              </div>
              <span
                className="text-sm"
                style={
                  isDone
                    ? { color: "#10b981" }
                    : isActive
                    ? { color: "#06b6d4" }
                    : { color: "#475569" }
                }
              >
                {stage.label}
                {isDone && " ✓"}
              </span>
            </motion.div>
          );
        })}
      </div>
    </div>
  );
}

export function useAnalysisProgress() {
  // For use in the result page to simulate progress stages
  // In production this would be driven by actual API events
  return { stages: ANALYSIS_STAGES };
}
