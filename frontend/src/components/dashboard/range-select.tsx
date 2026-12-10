"use client";

import { cn } from "@/lib/cn";
import type { DashboardRange } from "@/lib/api/types";

export const RANGE_OPTIONS: { value: DashboardRange; label: string; description: string }[] = [
  { value: "7d", label: "7 days", description: "Last 7 days" },
  { value: "30d", label: "30 days", description: "Last 30 days" },
  { value: "90d", label: "90 days", description: "Last 90 days" },
  { value: "all", label: "All", description: "All time" },
];

/** The label of the active range, for the page header. */
export function rangeLabel(range: DashboardRange): string {
  return RANGE_OPTIONS.find((option) => option.value === range)?.description ?? range;
}

interface RangeSelectProps {
  value: DashboardRange;
  onChange: (range: DashboardRange) => void;
  disabled?: boolean;
}

/** The time range of the assessment count, the posture trend, and the history. */
export function RangeSelect({ value, onChange, disabled = false }: RangeSelectProps) {
  return (
    <div
      role="group"
      aria-label="Time range"
      className="inline-flex rounded-lg border border-line bg-navy-700/70 p-0.5"
    >
      {RANGE_OPTIONS.map((option) => {
        const active = option.value === value;
        return (
          <button
            key={option.value}
            type="button"
            aria-pressed={active}
            disabled={disabled}
            onClick={() => onChange(option.value)}
            className={cn(
              "h-8 rounded-md px-3 text-xs font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/60 disabled:cursor-not-allowed disabled:opacity-50",
              active ? "bg-accent text-white" : "text-ink-muted hover:text-ink",
            )}
          >
            {option.label}
          </button>
        );
      })}
    </div>
  );
}
