"use client";
import Link from "next/link";
import { Shield, Activity, Menu, X, Home, LayoutDashboard, Settings } from "lucide-react";
import { useState, useEffect } from "react";

const links = [
  { href: "/", label: "Home", icon: Home },
  { href: "/dashboard", label: "Dashboard", icon: LayoutDashboard },
  { href: "/status", label: "API Status", icon: Activity },
  { href: "/settings", label: "Settings", icon: Settings },
];

export function Navbar() {
  const [mobileOpen, setMobileOpen] = useState(false);
  // mounted tracks whether we're on the client after hydration
  const [mounted, setMounted] = useState(false);
  // isDesktop is only meaningful after mount
  const [isDesktop, setIsDesktop] = useState(false);

  useEffect(() => {
    const mq = window.matchMedia("(min-width: 768px)");
    const update = () => {
      setIsDesktop(mq.matches);
      if (mq.matches) setMobileOpen(false);
    };
    update();
    setMounted(true);
    mq.addEventListener("change", update);
    return () => mq.removeEventListener("change", update);
  }, []);

  // SSR + pre-mount: show desktop nav by default (avoids layout shift on desktop).
  // suppressHydrationWarning on <nav> silences Dark Reader attribute diffs.
  const showDesktop = !mounted || isDesktop;
  const showMobile = mounted && !isDesktop;

  return (
    <nav
      suppressHydrationWarning
      style={{
        position: "sticky",
        top: 0,
        zIndex: 50,
        backgroundColor: "rgba(2, 8, 23, 0.97)",
        borderBottom: "1px solid rgba(6, 182, 212, 0.15)",
        backdropFilter: "blur(12px)",
        WebkitBackdropFilter: "blur(12px)",
      }}
    >
      {/* Main bar */}
      <div
        style={{
          maxWidth: "1280px",
          margin: "0 auto",
          padding: "0 16px",
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          height: "64px",
        }}
      >
        {/* Logo */}
        <Link
          href="/"
          style={{
            display: "flex",
            alignItems: "center",
            gap: "10px",
            textDecoration: "none",
            flexShrink: 0,
          }}
        >
          <div
            style={{
              padding: "6px",
              borderRadius: "8px",
              backgroundColor: "rgba(6, 182, 212, 0.15)",
              border: "1px solid rgba(6, 182, 212, 0.3)",
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
            }}
          >
            <Shield style={{ width: "20px", height: "20px", color: "#06b6d4" }} />
          </div>
          <span style={{ fontWeight: 700, fontSize: "18px", color: "#ffffff", letterSpacing: "-0.01em" }}>
            Threat<span style={{ color: "#06b6d4" }}>Lens</span>
          </span>
        </Link>

        {/* Desktop nav — always in DOM; hidden via display:none on mobile after mount */}
        <div
          style={{
            display: showDesktop ? "flex" : "none",
            alignItems: "center",
            gap: "28px",
          }}
        >
          {links.map(({ href, label, icon: Icon }) => (
            <Link
              key={href}
              href={href}
              style={{
                display: "flex",
                alignItems: "center",
                gap: "6px",
                fontSize: "14px",
                color: "#94a3b8",
                textDecoration: "none",
                transition: "color 0.15s",
                whiteSpace: "nowrap",
              }}
              onMouseEnter={(e) => (e.currentTarget.style.color = "#e2e8f0")}
              onMouseLeave={(e) => (e.currentTarget.style.color = "#94a3b8")}
            >
              <Icon style={{ width: "14px", height: "14px", flexShrink: 0 }} />
              {label}
            </Link>
          ))}
        </div>

        {/* Mobile hamburger — hidden via display:none on desktop after mount */}
        <button
          onClick={() => setMobileOpen((o) => !o)}
          aria-label="Toggle navigation menu"
          style={{
            display: showMobile ? "flex" : "none",
            background: "none",
            border: "none",
            cursor: "pointer",
            padding: "8px",
            color: "#94a3b8",
            alignItems: "center",
            justifyContent: "center",
            borderRadius: "6px",
          }}
        >
          {mobileOpen
            ? <X style={{ width: "22px", height: "22px" }} />
            : <Menu style={{ width: "22px", height: "22px" }} />
          }
        </button>
      </div>

      {/* Mobile dropdown menu — only visible after mount on small screens */}
      {showMobile && mobileOpen && (
        <div
          style={{
            borderTop: "1px solid rgba(6, 182, 212, 0.15)",
            padding: "8px 16px 16px",
            display: "flex",
            flexDirection: "column",
            gap: "2px",
          }}
        >
          {links.map(({ href, label, icon: Icon }) => (
            <Link
              key={href}
              href={href}
              onClick={() => setMobileOpen(false)}
              style={{
                display: "flex",
                alignItems: "center",
                gap: "10px",
                padding: "12px 8px",
                fontSize: "15px",
                color: "#94a3b8",
                textDecoration: "none",
                borderRadius: "8px",
                transition: "background 0.15s, color 0.15s",
              }}
              onMouseEnter={(e) => {
                e.currentTarget.style.backgroundColor = "rgba(6,182,212,0.08)";
                e.currentTarget.style.color = "#e2e8f0";
              }}
              onMouseLeave={(e) => {
                e.currentTarget.style.backgroundColor = "transparent";
                e.currentTarget.style.color = "#94a3b8";
              }}
            >
              <Icon style={{ width: "18px", height: "18px", flexShrink: 0 }} />
              {label}
            </Link>
          ))}
        </div>
      )}
    </nav>
  );
}
