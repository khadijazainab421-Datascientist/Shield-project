"use client";

import type { ReactNode } from "react";
import { HealthProvider } from "./health-provider";
import { SessionProvider } from "./session-provider";
import { ToastProvider } from "./toast-provider";

export function Providers({ children }: { children: ReactNode }) {
  return (
    <ToastProvider>
      <SessionProvider>
        <HealthProvider>{children}</HealthProvider>
      </SessionProvider>
    </ToastProvider>
  );
}
