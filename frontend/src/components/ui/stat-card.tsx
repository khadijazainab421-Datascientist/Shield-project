import type { ReactNode } from "react";
import { cn } from "@/lib/cn";
import { Card } from "./card";
import { Skeleton } from "./skeleton";

interface StatCardProps {
  label: string;
  value: ReactNode;
  hint: ReactNode;
  icon: ReactNode;
  loading?: boolean;
  /** `accent` is the orange hero card; the default is the standard surface. */
  tone?: "default" | "accent";
}

export function StatCard({ label, value, hint, icon, loading = false, tone = "default" }: StatCardProps) {
  const accent = tone === "accent";
  return (
    <Card
      className={cn(
        "group p-5 transition-all duration-200 hover:-translate-y-0.5",
        accent
          ? "border-accent/40 bg-linear-to-br from-accent-600 via-accent to-accent-400 hover:shadow-[0_18px_40px_-20px_rgba(255,90,31,0.6)]"
          : "hover:border-accent/40 hover:shadow-[0_18px_40px_-20px_rgba(255,90,31,0.35)]",
      )}
    >
      <div className="flex items-start justify-between gap-3">
        <p
          className={cn(
            "text-[11px] font-medium uppercase tracking-wider",
            accent ? "text-white/85" : "text-ink-faint",
          )}
        >
          {label}
        </p>
        <span
          className={cn(
            "flex h-8 w-8 items-center justify-center rounded-lg border transition-colors",
            accent
              ? "border-white/30 bg-white/15 text-white"
              : "border-line bg-navy-700/50 text-ink-muted group-hover:border-accent/40 group-hover:text-accent",
          )}
        >
          {icon}
        </span>
      </div>
      {loading ? (
        <Skeleton className={cn("mt-4 h-8 w-24", accent && "opacity-60")} />
      ) : (
        <p className="mt-4 text-2xl font-semibold tracking-tight text-white">{value}</p>
      )}
      <div className={cn("mt-1 text-xs", accent ? "text-white/90" : "text-ink-muted")}>{hint}</div>
    </Card>
  );
}
