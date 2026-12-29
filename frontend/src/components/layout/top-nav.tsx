"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useRef, useState } from "react";
import { ChevronDown, LogOut, Menu, User } from "lucide-react";
import { NotificationBell } from "@/components/layout/notification-bell";
import { useHealth, type ServiceStatus } from "@/components/providers/health-provider";
import { useSession } from "@/components/providers/session-provider";
import { RoleBadge, SoonBadge } from "@/components/ui/badge";
import { ButtonLink } from "@/components/ui/button-link";
import { StatusDot, type DotTone } from "@/components/ui/status-dot";
import { cn } from "@/lib/cn";
import { initials } from "@/lib/format";
import { activeNavItem } from "@/lib/navigation";

const serviceState: Record<ServiceStatus, { tone: DotTone; label: string }> = {
  loading: { tone: "idle", label: "Checking service" },
  operational: { tone: "ok", label: "Service operational" },
  degraded: { tone: "warn", label: "Service degraded" },
  unavailable: { tone: "danger", label: "Service unreachable" },
};

export function TopNav({ onOpenMobile }: { onOpenMobile: () => void }) {
  const pathname = usePathname();
  const { status, me, signOut } = useSession();
  const health = useHealth();
  const [menuOpen, setMenuOpen] = useState(false);
  const menuRef = useRef<HTMLDivElement>(null);

  const current = activeNavItem(pathname);
  const service = serviceState[health.status];

  useEffect(() => {
    if (!menuOpen) return;
    const onPointerDown = (event: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(event.target as Node)) setMenuOpen(false);
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") setMenuOpen(false);
    };
    document.addEventListener("mousedown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("mousedown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [menuOpen]);

  return (
    <header className="sticky top-0 z-30 flex h-16 items-center gap-3 border-b border-line bg-navy-900/80 px-4 backdrop-blur sm:px-6 lg:px-8">
      <button
        type="button"
        onClick={onOpenMobile}
        aria-label="Open navigation"
        className="rounded-lg p-2 text-ink-muted transition-colors hover:bg-navy-700/60 hover:text-ink lg:hidden"
      >
        <Menu className="h-5 w-5" />
      </button>

      <div className="flex min-w-0 items-center gap-2">
        <h1 className="truncate text-sm font-semibold text-ink">{current?.label ?? "CyberShield"}</h1>
        {current?.status === "soon" ? <SoonBadge /> : null}
      </div>

      <div className="ml-auto flex items-center gap-3">
        <div
          className="hidden items-center gap-2 rounded-full border border-line bg-navy-800/80 px-3 py-1.5 text-xs text-ink-muted sm:flex"
          title={
            health.checks
              ? `Database ${health.checks.database} · Redis ${health.checks.redis}`
              : service.label
          }
        >
          <StatusDot tone={service.tone} pulse={health.status === "operational"} />
          <span>{service.label}</span>
        </div>

        {status === "authenticated" && me ? (
          <>
            <NotificationBell />
            <div className="relative" ref={menuRef}>
              <button
                type="button"
                onClick={() => setMenuOpen((open) => !open)}
                aria-haspopup="menu"
                aria-expanded={menuOpen}
                className="flex items-center gap-2 rounded-full border border-line bg-navy-800/80 py-1 pl-1 pr-2.5 text-left transition-colors hover:border-accent/40"
              >
                <span className="flex h-7 w-7 items-center justify-center rounded-full bg-accent/20 text-xs font-semibold text-accent-400">
                  {initials(me.user.full_name ?? me.user.email)}
                </span>
                <span className="hidden max-w-40 truncate text-xs text-ink sm:block">{me.user.email}</span>
                <ChevronDown className={cn("h-3.5 w-3.5 text-ink-faint transition-transform", menuOpen && "rotate-180")} />
              </button>
              {menuOpen ? (
                <div
                  role="menu"
                  className="absolute right-0 mt-2 w-64 animate-scale-in rounded-xl border border-line bg-navy-800 p-1 shadow-2xl"
                >
                  <div className="border-b border-line px-3 py-2.5">
                    <p className="truncate text-sm font-medium text-ink">{me.user.full_name ?? "Signed in"}</p>
                    <p className="truncate text-xs text-ink-muted">{me.user.email}</p>
                    <div className="mt-2 flex items-center gap-2">
                      <RoleBadge role={me.role} />
                      <span className="truncate text-[11px] text-ink-faint">{me.organization.name}</span>
                    </div>
                  </div>
                  <Link
                    href="/settings"
                    role="menuitem"
                    onClick={() => setMenuOpen(false)}
                    className="mt-1 flex items-center gap-2 rounded-lg px-3 py-2 text-sm text-ink-muted transition-colors hover:bg-navy-700/60 hover:text-ink"
                  >
                    <User className="h-4 w-4" />
                    Account settings
                  </Link>
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      setMenuOpen(false);
                      void signOut();
                    }}
                    className="flex w-full items-center gap-2 rounded-lg px-3 py-2 text-sm text-ink-muted transition-colors hover:bg-danger/10 hover:text-danger"
                  >
                    <LogOut className="h-4 w-4" />
                    Sign out
                  </button>
                </div>
              ) : null}
            </div>
          </>
        ) : status === "loading" ? (
          <div className="skeleton h-8 w-24 rounded-full" />
        ) : (
          <div className="flex items-center gap-2">
            <ButtonLink href="/login" variant="ghost" size="sm">
              Sign in
            </ButtonLink>
            <ButtonLink href="/register" size="sm">
              Get started
            </ButtonLink>
          </div>
        )}
      </div>
    </header>
  );
}
