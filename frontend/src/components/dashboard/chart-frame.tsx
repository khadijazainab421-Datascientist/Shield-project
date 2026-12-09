import type { ReactNode } from "react";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { EmptyState, ErrorState } from "@/components/ui/states";
import type { AsyncStatus } from "@/hooks/use-async";

export interface DataTable {
  caption: string;
  columns: string[];
  rows: (string | number)[][];
}

interface ChartFrameProps {
  title: string;
  description?: ReactNode;
  /** Shown in the header, for example the "Provisional" badge. */
  action?: ReactNode;
  /** The legend, shown above the chart once there is something to draw. */
  legend?: ReactNode;
  status: AsyncStatus;
  error?: unknown;
  onRetry?: () => void;
  empty?: boolean;
  emptyTitle?: string;
  emptyDescription?: string;
  /** The text alternative of the chart: a table for assistive technology. */
  table?: DataTable;
  className?: string;
  children: ReactNode;
}

/**
 * The card around a chart: title, legend, skeleton, error with retry, empty
 * state, and the hidden data table. It holds no chart code, so the charting
 * library stays in the lazy chunk of the chart itself.
 */
export function ChartFrame({
  title,
  description,
  action,
  legend,
  status,
  error,
  onRetry,
  empty = false,
  emptyTitle,
  emptyDescription,
  table,
  className,
  children,
}: ChartFrameProps) {
  const showChart = status === "success" && !empty;
  return (
    <Card className={className}>
      <CardHeader title={title} description={description} action={action} />
      <CardBody>
        {status === "loading" || status === "idle" ? (
          <div className="space-y-3" aria-busy="true" aria-label={`Loading ${title}`}>
            <Skeleton className="h-3 w-48" />
            <Skeleton className="h-64 w-full" />
          </div>
        ) : status === "error" ? (
          <ErrorState title={`Could not load ${title.toLowerCase()}`} error={error} onRetry={onRetry} />
        ) : empty ? (
          <EmptyState title={emptyTitle ?? "Nothing to show"} description={emptyDescription} />
        ) : null}
        {showChart && legend ? <div className="mb-4">{legend}</div> : null}
        {showChart ? children : null}
        {showChart && table ? (
          // The clipping element is the div: a table is never narrower than
          // its content, so the class on the table itself would let a wide
          // table widen the page.
          <div className="sr-only">
            <table>
              <caption>{table.caption}</caption>
              <thead>
                <tr>
                  {table.columns.map((column) => (
                    <th key={column} scope="col">
                      {column}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {table.rows.map((row, index) => (
                  <tr key={index}>
                    {row.map((cell, cellIndex) => (
                      <td key={cellIndex}>{cell}</td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : null}
      </CardBody>
    </Card>
  );
}

/** One entry of a chart legend: a swatch in the series colour and its label. */
export function LegendSwatch({
  color,
  line = false,
  dashed = false,
  children,
}: {
  color: string;
  /** A line swatch instead of a square. */
  line?: boolean;
  dashed?: boolean;
  children: ReactNode;
}) {
  return (
    <span className="inline-flex items-center gap-2 text-xs text-ink-muted">
      {line ? (
        <span
          className="w-4 border-t-2"
          style={{ borderColor: color, borderStyle: dashed ? "dashed" : "solid" }}
          aria-hidden
        />
      ) : (
        <span className="h-2 w-2 rounded-sm" style={{ backgroundColor: color }} aria-hidden />
      )}
      {children}
    </span>
  );
}
