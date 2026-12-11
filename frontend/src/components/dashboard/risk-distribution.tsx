"use client";

import { SeverityBadge } from "@/components/ui/badge";
import { cn } from "@/lib/cn";
import type { Severity, SeverityRow } from "@/lib/api/types";

const barColors: Record<Severity, string> = {
  critical: "bg-danger",
  high: "bg-accent",
  medium: "bg-warn",
  low: "bg-info",
  info: "bg-ink-faint",
};

interface RiskDistributionProps {
  rows: SeverityRow[];
  total: number;
  /** The severity the findings table is filtered by, if any. */
  selected: Severity | "";
  onSelect: (severity: Severity | "") => void;
}

/**
 * The open risk by severity. The count and the share of every row come from
 * the API; the bar is the share the API returned. A row filters the findings
 * table by its severity, and selecting it again clears the filter.
 */
export function RiskDistribution({ rows, total, selected, onSelect }: RiskDistributionProps) {
  return (
    <div>
      <p className="text-xs text-ink-muted">
        <span className="font-mono text-ink">{total}</span> open findings in the latest assessment
      </p>
      <ul className="mt-3 space-y-1">
        {rows.map((row) => {
          const active = selected === row.severity;
          return (
            <li key={row.severity}>
              <button
                type="button"
                aria-pressed={active}
                onClick={() => onSelect(active ? "" : row.severity)}
                className={cn(
                  "w-full rounded-lg border px-3 py-2 text-left transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/60",
                  active ? "border-accent/50 bg-accent/10" : "border-transparent hover:bg-navy-700/40",
                )}
              >
                <span className="flex items-center justify-between gap-3">
                  <SeverityBadge severity={row.severity} />
                  <span className="font-mono text-sm text-ink">{row.count}</span>
                </span>
                <span className="mt-2 flex items-center gap-2">
                  <span className="h-1.5 flex-1 overflow-hidden rounded-full bg-navy-700" aria-hidden>
                    <span
                      className={cn("block h-full rounded-full", barColors[row.severity])}
                      style={{ width: `${row.share}%` }}
                    />
                  </span>
                  <span className="w-12 text-right font-mono text-[11px] text-ink-muted">
                    {row.share.toFixed(1)}%
                  </span>
                </span>
              </button>
            </li>
          );
        })}
      </ul>
      <p className="mt-3 text-[11px] text-ink-faint">
        Select a severity to filter the latest findings.
      </p>
    </div>
  );
}
