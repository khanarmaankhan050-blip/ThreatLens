import type { Metadata } from "next";
import { Inter } from "next/font/google";
import "./globals.css";
import { Navbar } from "@/components/layout/Navbar";
import { Footer } from "@/components/layout/Footer";

const inter = Inter({
  subsets: ["latin"],
  weight: ["300", "400", "500", "600", "700"],
  display: "swap",
});

export const metadata: Metadata = {
  title: "ThreatLens — Evidence-Based Threat Analysis",
  description: "Evidence-based threat analysis for suspicious URLs, IP addresses and email messages.",
  keywords: ["cybersecurity", "threat analysis", "phishing", "malware", "IP reputation", "ThreatLens"],
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className={inter.className} style={{ backgroundColor: "#020817" }} suppressHydrationWarning>
      <body style={{ minHeight: "100vh", backgroundColor: "#020817", color: "#e2e8f0" }} suppressHydrationWarning>
        <Navbar />
        <main style={{ minHeight: "100vh", backgroundColor: "#020817" }}>
          {children}
        </main>
        <Footer />
      </body>
    </html>
  );
}
