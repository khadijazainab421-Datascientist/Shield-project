"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { PanelLeftClose, PanelLeftOpen, Shield, X } from "lucide-react";
import { useSession } from "@/components/providers/session-provider";
import { cn } from "@/lib/cn";
import { NAV_ITEMS } from "@/lib/navigation";

interface SidebarProps {
  collapsed: boolean;
  onToggle: () => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
}

export function Sidebar({ collapsed, onToggle, mobileOpen, onCloseMobile }: SidebarProps) {
  const pathname = usePathname();
  const { me } = useSession();

  const content = (mobile: boolean) => {
    const compact = collapsed && !mobile;
    return (
      <div className="flex h-full flex-col">
        <div className="flex h-16 items-center gap-3 border-b border-line px-4">
          <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-accent text-white shadow-[0_10px_28px_-10px_rgba(255,90,31,0.8)]">
            <Shield className="h-5 w-5" />
          </span>
          {!compact ? (
            <div className="min-w-0">
              <p className="truncate text-sm font-semibold tracking-tight text-ink">CyberShield</p>
              <p className="truncate text-[11px] text-ink-faint">
                {me ? me.organization.name : "Security workspace"}
              </p>
            </div>
          ) : null}
          {mobile ? (
            <button
              type="button"
              onClick={onCloseMobile}
              aria-label="Close navigation"
              className="ml-auto rounded-lg p-1.5 text-ink-faint transition-colors hover:bg-navy-700/60 hover:text-ink"
            >
              <X className="h-4 w-4" />
            </button>
          ) : null}
        </div>

        <nav className="flex-1 space-y-1 overflow-y-auto px-3 py-4" aria-label="Main">
          {NAV_ITEMS.map((item) => {
            const active = item.href === "/" ? pathname === "/" : pathname.startsWith(item.href);
            const Icon = item.icon;
            return (
              <Link
                key={item.href}
                href={item.href}
                onClick={mobile ? onCloseMobile : undefined}
                title={compact ? item.label : undefined}
                aria-current={active ? "page" : undefined}
                className={cn(
                  "group relative flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-all duration-200",
                  active ? "bg-accent/12 text-white" : "text-ink-muted hover:bg-navy-700/60 hover:text-ink",
                  compact && "justify-center px-0",
                )}
              >
                {active ? (
                  <span className="absolute left-0 top-1/2 h-6 w-0.5 -translate-y-1/2 rounded-r bg-accent" />
                ) : null}
                <Icon
                  className={cn(
                    "h-4 w-4 shrink-0 transition-colors",
                    active ? "text-accent" : "text-ink-faint group-hover:text-ink",
                  )}
                />
                {!compact ? <span className="truncate">{item.label}</span> : null}
                {item.status === "soon" && !compact ? (
                  <span className="ml-auto rounded-full border border-line px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide text-ink-faint">
                    Soon
                  </span>
                ) : null}
              </Link>
            );
          })}
        </nav>

        {!mobile ? (
          <div className="border-t border-line p-3">
            <button
              type="button"
              onClick={onToggle}
              aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
              className="flex w-full items-center justify-center gap-2 rounded-lg px-3 py-2 text-xs text-ink-faint transition-colors hover:bg-navy-700/60 hover:text-ink"
            >
              {collapsed ? (
                <PanelLeftOpen className="h-4 w-4" />
              ) : (
                <>
                  <PanelLeftClose className="h-4 w-4" />
                  <span>Collapse</span>
                </>
              )}
            </button>
          </div>
        ) : null}
      </div>
    );
  };

  return (
    <>
      <aside
        className={cn(
          "hidden shrink-0 border-r border-line bg-navy-850/80 backdrop-blur transition-[width] duration-300 ease-out lg:block",
          collapsed ? "w-18" : "w-68",
        )}
      >
        {content(false)}
      </aside>

      {mobileOpen ? (
        <div className="fixed inset-0 z-50 lg:hidden">
          <div
            className="absolute inset-0 animate-fade-in bg-navy-950/70 backdrop-blur-xs"
            onClick={onCloseMobile}
            aria-hidden
          />
          <aside className="relative z-10 h-full w-72 border-r border-line bg-navy-850">{content(true)}</aside>
        </div>
      ) : null}
    </>
  );
}
