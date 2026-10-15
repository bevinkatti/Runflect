"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { Activity, BarChart3, ChevronDown, Command, Menu, PackageSearch, ShieldCheck, X } from "lucide-react";
import { useState } from "react";
import { Brand } from "@/components/Brand";

const items = [
  { href: "/dashboard", label: "Overview", icon: Activity },
  { href: "/runs", label: "Runs", icon: Command },
  { href: "/policies", label: "Policies", icon: ShieldCheck },
  { href: "/bench", label: "Bench", icon: BarChart3 },
  { href: "/supply-chain", label: "Supply Chain", icon: PackageSearch },
];

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const [open, setOpen] = useState(false);
  return (
    <div className="app-frame">
      <aside className={`sidebar ${open ? "sidebar-open" : ""}`}>
        <div className="sidebar-top">
          <Brand href="/dashboard" />
          <button className="icon-button sidebar-close" onClick={() => setOpen(false)} aria-label="Close navigation"><X size={19} /></button>
        </div>
        <div className="workspace-switch">
          <span className="workspace-icon">L</span>
          <span className="workspace-copy"><strong>Local workspace</strong><small>On this machine</small></span>
          <ChevronDown size={15} className="muted-icon" />
        </div>
        <p className="nav-label">WORKSPACE</p>
        <nav className="side-nav" aria-label="Application navigation">
          {items.map(({ href, label, icon: Icon }) => {
            const active = href === "/runs" ? pathname.startsWith("/runs") : pathname === href;
            return <Link key={href} href={href} onClick={() => setOpen(false)} className={`side-link ${active ? "active" : ""}`} aria-current={active ? "page" : undefined}>
              <Icon size={17} strokeWidth={1.8} aria-hidden="true" /><span>{label}</span>{label === "Runs" && <span className="nav-arrow">↗</span>}
            </Link>;
          })}
        </nav>
        <div className="sidebar-bottom">
          <div className="local-note"><span className="pulse-dot" /> Local API · loopback only</div>
          <div className="sidebar-version"><span>RUNFLECT WEB</span><span>v0.1</span></div>
        </div>
      </aside>
      {open && <button className="mobile-scrim" onClick={() => setOpen(false)} aria-label="Close navigation overlay" />}
      <div className="app-main">
        <header className="app-topbar">
          <button className="icon-button mobile-menu" onClick={() => setOpen(true)} aria-label="Open navigation"><Menu size={20} /></button>
          <div className="breadcrumb"><span>Runflect</span><span className="crumb-slash">/</span><strong>{items.find((item) => item.href === pathname)?.label || (pathname.startsWith("/runs/") ? "Trace detail" : "Workspace")}</strong></div>
          <div className="topbar-right"><span className="local-badge"><span className="pulse-dot" />LOCAL</span><span className="topbar-separator" /><span className="avatar">R</span></div>
        </header>
        <main className="app-content">{children}</main>
      </div>
    </div>
  );
}
