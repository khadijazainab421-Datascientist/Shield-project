"use client";

import { useCallback, useState, useSyncExternalStore, type ReactNode } from "react";
import { SessionNotice } from "./session-notice";
import { Sidebar } from "./sidebar";
import { TopNav } from "./top-nav";

const STORAGE_KEY = "cybershield.sidebar.collapsed";
const CHANGE_EVENT = "cybershield:sidebar";

function subscribe(onChange: () => void): () => void {
  window.addEventListener("storage", onChange);
  window.addEventListener(CHANGE_EVENT, onChange);
  return () => {
    window.removeEventListener("storage", onChange);
    window.removeEventListener(CHANGE_EVENT, onChange);
  };
}

function getSnapshot(): boolean {
  return window.localStorage.getItem(STORAGE_KEY) === "1";
}

/** The server has no storage, so the first server render is always expanded. */
function getServerSnapshot(): boolean {
  return false;
}

export function AppShell({ children }: { children: ReactNode }) {
  const collapsed = useSyncExternalStore(subscribe, getSnapshot, getServerSnapshot);
  const [mobileOpen, setMobileOpen] = useState(false);

  const toggle = useCallback(() => {
    window.localStorage.setItem(STORAGE_KEY, collapsed ? "0" : "1");
    window.dispatchEvent(new Event(CHANGE_EVENT));
  }, [collapsed]);

  return (
    <div className="flex min-h-screen">
      <Sidebar
        collapsed={collapsed}
        onToggle={toggle}
        mobileOpen={mobileOpen}
        onCloseMobile={() => setMobileOpen(false)}
      />
      <div className="flex min-w-0 flex-1 flex-col">
        <TopNav onOpenMobile={() => setMobileOpen(true)} />
        <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-6 sm:px-6 lg:px-8">
          <SessionNotice />
          {children}
        </main>
        <footer className="border-t border-line px-4 py-4 text-xs text-ink-faint sm:px-6 lg:px-8">
          CyberShield · Findings are configuration observations, not proof of exploitability.
        </footer>
      </div>
    </div>
  );
}
