"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { Activity, BarChart3, BookOpen, Command, Menu, PackageSearch, ShieldAlert, ShieldCheck, X } from "lucide-react";
import { useState } from "react";
import { Brand } from "@/components/Brand";

const groups = [
  { label: "Overview", items: [{ href: "/dashboard", label: "Overview", icon: Activity }] },
  { label: "Observe", items: [{ href: "/runs", label: "Runs", icon: Command }] },
  { label: "Protect", items: [
    { href: "/policies", label: "Policies", icon: ShieldCheck },
    { href: "/security", label: "Security", icon: ShieldAlert },
  ] },
  { label: "Evaluate", items: [{ href: "/bench", label: "Bench", icon: BarChart3 }] },
  { label: "Understand", items: [{ href: "/supply-chain", label: "Supply Chain", icon: PackageSearch }] },
];
const items = groups.flatMap(({ items: groupItems }) => groupItems);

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
        </div>
        <nav className="workspace-nav" aria-label="Workspace navigation">
          {groups.map(({ label: groupLabel, items: groupItems }) => <div className="nav-group" key={groupLabel} role="group" aria-label={groupLabel}>
            {groupLabel !== "Overview" && <p className="nav-label">{groupLabel}</p>}
            <div className="side-nav">
              {groupItems.map(({ href, label, icon: Icon }) => {
                const active = href === "/runs" ? pathname.startsWith("/runs") : pathname === href;
                return <Link key={href} href={href} onClick={() => setOpen(false)} className={`side-link ${active ? "active" : ""}`} aria-current={active ? "page" : undefined}>
                  <Icon size={17} strokeWidth={1.8} aria-hidden="true" /><span>{label}</span>
                </Link>;
              })}
            </div>
          </div>)}
        </nav>
        <div className="sidebar-bottom">
          <Link href="/#install" onClick={() => setOpen(false)} className="side-link getting-started-link"><BookOpen size={16} strokeWidth={1.8} aria-hidden="true" /><span>Get started</span></Link>
          <div className="local-note"><span className="pulse-dot" /> Local API · loopback only</div>
          <div className="sidebar-version"><span>RUNFLECT WEB</span><span>v0.1.0</span></div>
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
