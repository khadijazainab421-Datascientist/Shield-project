import { cn } from "@/lib/cn";

export type ProgressTone = "accent" | "ok" | "info" | "warn" | "danger";

const fills: Record<ProgressTone, string> = {
  accent: "bg-accent",
  ok: "bg-ok",
  info: "bg-info",
  warn: "bg-warn",
  danger: "bg-danger",
};

interface ProgressProps {
  value: number;
  max: number;
  /** What the bar measures, for screen readers. */
  label: string;
  tone?: ProgressTone;
  className?: string;
}

/** How much of a whole is done. The bar is a proportion of `value` to `max`; it carries no number of its own. */
export function Progress({ value, max, label, tone = "accent", className }: ProgressProps) {
  const ceiling = Math.max(0, max);
  const current = Math.min(Math.max(0, value), ceiling);
  const percent = ceiling === 0 ? 0 : (current / ceiling) * 100;
  return (
    <div
      role="progressbar"
      aria-label={label}
      aria-valuemin={0}
      aria-valuemax={ceiling}
      aria-valuenow={current}
      className={cn("h-2 w-full overflow-hidden rounded-full bg-navy-700", className)}
    >
      <div
        className={cn("h-full rounded-full transition-[width] duration-300 motion-reduce:transition-none", fills[tone])}
        style={{ width: `${percent}%` }}
      />
    </div>
  );
}
