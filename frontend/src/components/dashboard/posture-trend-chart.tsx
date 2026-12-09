"use client";

import {
  CartesianGrid,
  Line,
  LineChart,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
  type TooltipContentProps,
} from "recharts";
import type { PosturePoint } from "@/lib/api/types";
import { formatDateTime } from "@/lib/format";
import {
  CURRENT_SCORE_COLOR,
  GRID_COLOR,
  POSTURE_LINE_COLOR,
  TICK_COLOR,
  formatShortDate,
} from "./chart-config";

interface PostureDatum {
  at: number;
  score: number;
  hostname: string;
  deleted: boolean;
  finishedAt: string;
}

interface PostureTrendChartProps {
  /** The completed assessments of the range, oldest first. */
  points: PosturePoint[];
  /** The current provisional score, drawn as a reference line. */
  currentScore: number;
}

function PostureTooltip({ active, payload }: TooltipContentProps) {
  const point = payload[0]?.payload as PostureDatum | undefined;
  if (!active || !point) return null;
  return (
    <div className="rounded-lg border border-line bg-navy-900/95 px-3 py-2 text-xs shadow-lg">
      <p className="font-medium text-ink">{point.deleted ? `${point.hostname} (deleted)` : point.hostname}</p>
      <p className="text-ink-muted">{formatDateTime(point.finishedAt)}</p>
      <p className="mt-1 font-mono text-ink">Score {point.score}</p>
    </div>
  );
}

/**
 * One point per completed assessment: the score stored with that assessment,
 * at its finish time. Nothing is recalculated here. Loaded lazily, so the
 * charting library is not in the page's first bundle.
 */
export default function PostureTrendChart({ points, currentScore }: PostureTrendChartProps) {
  const data: PostureDatum[] = points.map((point) => ({
    at: new Date(point.finished_at).getTime(),
    score: point.score,
    hostname: point.asset_hostname,
    deleted: point.asset_deleted,
    finishedAt: point.finished_at,
  }));
  const first = data[0]?.at ?? 0;
  const last = data[data.length - 1]?.at ?? 0;
  // A single assessment would give the time scale a zero-width domain.
  const pad = first === last ? 12 * 60 * 60 * 1000 : 0;

  return (
    <div className="h-64 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <LineChart data={data} margin={{ top: 8, right: 12, bottom: 0, left: 0 }}>
          <CartesianGrid stroke={GRID_COLOR} strokeDasharray="3 3" vertical={false} />
          <XAxis
            dataKey="at"
            type="number"
            scale="time"
            domain={[first - pad, last + pad]}
            tickFormatter={(value) => formatShortDate(Number(value))}
            tick={{ fill: TICK_COLOR, fontSize: 11 }}
            axisLine={{ stroke: GRID_COLOR }}
            tickLine={false}
            minTickGap={32}
          />
          <YAxis
            domain={[0, 100]}
            width={32}
            tick={{ fill: TICK_COLOR, fontSize: 11 }}
            axisLine={false}
            tickLine={false}
          />
          <ReferenceLine y={currentScore} stroke={CURRENT_SCORE_COLOR} strokeDasharray="4 4" />
          <Tooltip content={PostureTooltip} />
          <Line
            type="monotone"
            dataKey="score"
            name="Score"
            stroke={POSTURE_LINE_COLOR}
            strokeWidth={2}
            dot={data.length <= 40 ? { r: 2.5, fill: POSTURE_LINE_COLOR, strokeWidth: 0 } : false}
            activeDot={{ r: 4 }}
            // "auto" animates in the browser only, and never under reduced motion.
            isAnimationActive="auto"
          />
        </LineChart>
      </ResponsiveContainer>
    </div>
  );
}
