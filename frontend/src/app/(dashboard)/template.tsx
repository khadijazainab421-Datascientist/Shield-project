import type { ReactNode } from "react";

/** Remounts on every navigation, so each page fades in. */
export default function DashboardTemplate({ children }: { children: ReactNode }) {
  return <div className="animate-fade-up">{children}</div>;
}
