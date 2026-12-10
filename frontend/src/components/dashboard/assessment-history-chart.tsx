"use client";

import type { ReactNode } from "react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { AssessmentBucket } from "@/lib/api/types";
import { ASSESSMENT_SERIES, GRID_COLOR, TICK_COLOR, formatUtcDate } from "./chart-config";

interface AssessmentHistoryChartProps {
  /** Every bucket of the range, zero-filled, ordered by start. */
  buckets: AssessmentBucket[];
  bucketSize: "day" | "week";
}

const tooltipContentStyle = {
  backgroundColor: "var(--color-navy-900)",
  borderColor: "var(--color-line)",
  borderRadius: "0.5rem",
  fontSize: "0.75rem",
};
const tooltipLabelStyle = { color: "var(--color-ink)", fontWeight: 600 };
const tooltipItemStyle = { color: "var(--color-ink-muted)" };

/**
 * One stacked bar per day or per Monday-to-Sunday week (UTC), by current
 * status. Loaded lazily, so the charting library is not in the page's first
 * bundle.
 */
export default function AssessmentHistoryChart({ buckets, bucketSize }: AssessmentHistoryChartProps) {
  return (
    <div className="h-64 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={buckets} margin={{ top: 8, right: 12, bottom: 0, left: 0 }}>
          <CartesianGrid stroke={GRID_COLOR} strokeDasharray="3 3" vertical={false} />
          <XAxis
            dataKey="start"
            tickFormatter={(value) => formatUtcDate(String(value))}
            tick={{ fill: TICK_COLOR, fontSize: 11 }}
            axisLine={{ stroke: GRID_COLOR }}
            tickLine={false}
            minTickGap={28}
          />
          <YAxis
            allowDecimals={false}
            width={32}
            tick={{ fill: TICK_COLOR, fontSize: 11 }}
            axisLine={false}
            tickLine={false}
          />
          <Tooltip
            labelFormatter={(label: ReactNode) =>
              `${bucketSize === "week" ? "Week of " : ""}${formatUtcDate(String(label))}`
            }
            contentStyle={tooltipContentStyle}
            labelStyle={tooltipLabelStyle}
            itemStyle={tooltipItemStyle}
          />
          {ASSESSMENT_SERIES.map((series) => (
            <Bar
              key={series.status}
              dataKey={series.status}
              name={series.label}
              stackId="assessments"
              fill={series.color}
              // "auto" animates in the browser only, and never under reduced motion.
              isAnimationActive="auto"
            />
          ))}
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}
