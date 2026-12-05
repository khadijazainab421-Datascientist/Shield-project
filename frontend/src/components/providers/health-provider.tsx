"use client";

import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { ApiError } from "@/lib/api/client";
import { healthApi, type HealthReady } from "@/lib/api/health";

export type ServiceStatus = "loading" | "operational" | "degraded" | "unavailable";

export interface HealthValue {
  status: ServiceStatus;
  checks: HealthReady["checks"] | null;
  lastCheckedAt: Date | null;
  reload: () => void;
}

const HealthContext = createContext<HealthValue | null>(null);
const POLL_INTERVAL_MS = 30_000;

/** Polls the API's readiness probe so the console shows the real service state. */
export function HealthProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<{
    status: ServiceStatus;
    checks: HealthReady["checks"] | null;
    at: Date | null;
  }>({ status: "loading", checks: null, at: null });
  const [nonce, setNonce] = useState(0);

  useEffect(() => {
    let active = true;
    const controller = new AbortController();

    const check = async () => {
      try {
        const ready = await healthApi.ready(controller.signal);
        if (active) setState({ status: "operational", checks: ready.checks, at: new Date() });
      } catch (cause) {
        if (!active || controller.signal.aborted) return;
        if (cause instanceof ApiError && cause.status === 503) {
          const checks = (cause.details?.checks as HealthReady["checks"] | undefined) ?? null;
          setState({ status: "degraded", checks, at: new Date() });
        } else {
          setState({ status: "unavailable", checks: null, at: new Date() });
        }
      }
    };

    void check();
    const timer = window.setInterval(() => void check(), POLL_INTERVAL_MS);
    return () => {
      active = false;
      controller.abort();
      window.clearInterval(timer);
    };
  }, [nonce]);

  const value = useMemo<HealthValue>(
    () => ({
      status: state.status,
      checks: state.checks,
      lastCheckedAt: state.at,
      reload: () => setNonce((current) => current + 1),
    }),
    [state],
  );

  return <HealthContext.Provider value={value}>{children}</HealthContext.Provider>;
}

export function useHealth(): HealthValue {
  const value = useContext(HealthContext);
  if (!value) throw new Error("useHealth must be used inside HealthProvider");
  return value;
}
