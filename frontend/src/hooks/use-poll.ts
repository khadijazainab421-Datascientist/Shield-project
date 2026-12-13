"use client";

import { useEffect, useRef } from "react";
import type { AsyncState } from "./use-async";

/** How often a page with something in progress is read again. */
export const POLL_INTERVAL_MS = 5_000;

type Pollable = Pick<AsyncState<unknown>, "status" | "refreshing"> & { reload: () => Promise<void> };

/**
 * Polls a request while `active` is true, and returns whether the timer is
 * armed.
 *
 * One timer, armed only while there is something to follow. A tick is skipped
 * while a request is in flight, so requests never overlap. The timer is
 * cleared when nothing is active any more (which includes a failed poll: the
 * request then shows its error and nothing retries on its own) and when the
 * page is left.
 */
export function usePoll(state: Pollable, active: boolean, intervalMs = POLL_INTERVAL_MS): boolean {
  const { status, refreshing, reload } = state;
  const inFlight = status === "loading" || refreshing;
  const latest = useRef(inFlight);
  useEffect(() => {
    latest.current = inFlight;
  });

  useEffect(() => {
    if (!active) return;
    const timer = window.setInterval(() => {
      if (latest.current) return;
      void reload();
    }, intervalMs);
    return () => window.clearInterval(timer);
  }, [active, reload, intervalMs]);

  return active;
}
