"use client";

import { Info, X } from "lucide-react";
import { useSession } from "@/components/providers/session-provider";
import { isFramed } from "@/lib/frame";

/** Explains why the visitor was signed out, with a way out of an embedded frame. */
export function SessionNotice() {
  const { notice, clearNotice } = useSession();
  if (!notice) return null;

  return (
    <div
      role="status"
      className="mb-5 flex animate-fade-in items-start gap-3 rounded-lg border border-warn/30 bg-warn/10 px-4 py-3 text-xs leading-relaxed text-ink"
    >
      <Info className="mt-0.5 h-4 w-4 shrink-0 text-warn" aria-hidden />
      <p className="min-w-0 flex-1">
        {notice}{" "}
        {isFramed() ? (
          <a
            href={window.location.href}
            target="_blank"
            rel="noreferrer"
            className="font-medium text-accent-400 underline underline-offset-2 transition-colors hover:text-accent"
          >
            Open in a new tab
          </a>
        ) : null}
      </p>
      <button
        type="button"
        onClick={clearNotice}
        aria-label="Dismiss"
        className="text-ink-faint transition-colors hover:text-ink"
      >
        <X className="h-4 w-4" />
      </button>
    </div>
  );
}
