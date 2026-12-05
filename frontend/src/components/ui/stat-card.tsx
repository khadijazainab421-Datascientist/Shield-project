import type { ReactNode } from "react";
import { Card } from "./card";
import { Skeleton } from "./skeleton";

interface StatCardProps {
  label: string;
  value: ReactNode;
  hint: ReactNode;
  icon: ReactNode;
  loading?: boolean;
}

export function StatCard({ label, value, hint, icon, loading = false }: StatCardProps) {
  return (
    <Card className="group p-5 transition-all duration-200 hover:-translate-y-0.5 hover:border-accent/40 hover:shadow-[0_18px_40px_-20px_rgba(255,90,31,0.35)]">
      <div className="flex items-start justify-between gap-3">
        <p className="text-[11px] font-medium uppercase tracking-wider text-ink-faint">{label}</p>
        <span className="flex h-8 w-8 items-center justify-center rounded-lg border border-line bg-navy-700/50 text-ink-muted transition-colors group-hover:border-accent/40 group-hover:text-accent">
          {icon}
        </span>
      </div>
      {loading ? (
        <Skeleton className="mt-4 h-8 w-24" />
      ) : (
        <p className="mt-4 text-2xl font-semibold tracking-tight text-white">{value}</p>
      )}
      <div className="mt-1 text-xs text-ink-muted">{hint}</div>
    </Card>
  );
}
