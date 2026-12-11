import type { ReactNode } from "react";
import { POLL_INTERVAL_MS } from "@/hooks/use-poll";

/** Says that the page is following something in progress, and how often it reads it again. */
export function PollingNotice({ children, intervalMs = POLL_INTERVAL_MS }: { children: ReactNode; intervalMs?: number }) {
  return (
    <p className="mb-4 inline-flex items-center gap-2 text-xs text-ink">
      <span className="relative flex h-2 w-2 shrink-0" aria-hidden>
        <span className="absolute inset-0 animate-ping rounded-full bg-info opacity-60 motion-reduce:animate-none" />
        <span className="relative h-2 w-2 rounded-full bg-info" />
      </span>
      {children} · refreshing every {intervalMs / 1000} seconds
    </p>
  );
}
