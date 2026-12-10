import type { ScanStatus } from "@/lib/api/types";

/**
 * What the two charts draw. Kept apart from the chart components, which
 * import the charting library, so the legend and the text alternative can use
 * the same labels without pulling that library into the page's first bundle.
 */

/** The stacked series of the assessment history, bottom to top. */
export const ASSESSMENT_SERIES: { status: ScanStatus; label: string; color: string }[] = [
  { status: "queued", label: "Queued", color: "var(--color-ink-faint)" },
  { status: "running", label: "Running", color: "var(--color-info)" },
  { status: "completed", label: "Completed", color: "var(--color-ok)" },
  { status: "failed", label: "Failed", color: "var(--color-danger)" },
  { status: "cancelled", label: "Cancelled", color: "var(--color-warn)" },
];

export const POSTURE_LINE_COLOR = "var(--color-accent)";
export const CURRENT_SCORE_COLOR = "var(--color-ink-muted)";
export const GRID_COLOR = "var(--color-line)";
export const TICK_COLOR = "var(--color-ink-faint)";

const utcDate = new Intl.DateTimeFormat("en-US", { dateStyle: "medium", timeZone: "UTC" });
const utcDateTime = new Intl.DateTimeFormat("en-US", {
  dateStyle: "medium",
  timeStyle: "short",
  timeZone: "UTC",
});

function toDate(value: string | number): Date | null {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? null : date;
}

/** A calendar date of the API (`2026-11-23`), read in UTC so it never shifts a day. */
export function formatUtcDate(value: string | number): string {
  const date = toDate(value);
  return date ? utcDate.format(date) : "—";
}

/** An instant of the API, read in UTC (the API's boundaries are UTC). */
export function formatUtcDateTime(value: string | number): string {
  const date = toDate(value);
  return date ? `${utcDateTime.format(date)} UTC` : "—";
}

const shortDate = new Intl.DateTimeFormat("en-US", { month: "short", day: "numeric" });

/** A tick label of a time axis, in the reader's time zone. */
export function formatShortDate(value: string | number): string {
  const date = toDate(value);
  return date ? shortDate.format(date) : "";
}
