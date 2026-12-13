"use client";

import type { ReactNode } from "react";
import { ArrowDown, ArrowUp, ArrowUpDown } from "lucide-react";
import { Skeleton } from "@/components/ui/skeleton";
import { cn } from "@/lib/cn";
import type { DataTableColumn, SortState } from "@/lib/table";

interface DataTableProps<T> {
  columns: readonly DataTableColumn<T>[];
  rows: readonly T[];
  rowKey: (row: T) => string;
  /** What the table shows, for screen readers. */
  caption: string;
  loading?: boolean;
  skeletonRows?: number;
  /** The active sort, and the header click handler. Sorting is off without `onSort`. */
  sort?: SortState | null;
  onSort?: (key: string) => void;
  /** Shown under the table while a sort is active. */
  sortNote?: ReactNode;
  /** Keeps the header visible while the rows scroll. */
  stickyHeader?: boolean;
  /**
   * Keeps the first column in view while a row scrolls sideways, so the row
   * can still be told apart on a narrow screen. On by default.
   */
  stickyFirstColumn?: boolean;
  className?: string;
}

function SortIcon({ active, direction }: { active: boolean; direction: "asc" | "desc" }) {
  const className = cn("h-3.5 w-3.5", active ? "text-accent" : "text-ink-faint/60");
  if (!active) return <ArrowUpDown className={className} aria-hidden />;
  return direction === "asc" ? (
    <ArrowUp className={className} aria-hidden />
  ) : (
    <ArrowDown className={className} aria-hidden />
  );
}

/**
 * The table every list page shares: the same header, row, and hover treatment
 * as the existing tables, horizontal scrolling on narrow screens with the
 * first column kept in view, a skeleton while loading, and optional sorting
 * by column header.
 *
 * The table renders nothing for an empty list: the page decides which empty
 * state belongs to it.
 */
export function DataTable<T>({
  columns,
  rows,
  rowKey,
  caption,
  loading = false,
  skeletonRows = 5,
  sort = null,
  onSort,
  sortNote,
  stickyHeader = false,
  stickyFirstColumn = true,
  className,
}: DataTableProps<T>) {
  if (loading) {
    return (
      <div className="space-y-3 px-5 py-4" aria-busy="true" aria-label={`Loading ${caption}`}>
        {Array.from({ length: skeletonRows }, (_, index) => (
          <Skeleton key={index} className="h-10 w-full" />
        ))}
      </div>
    );
  }
  if (rows.length === 0) return null;

  return (
    <>
      <div className={cn("overflow-x-auto", stickyHeader && "max-h-[32rem] overflow-y-auto", className)}>
        <table className="w-full text-left text-sm">
          <caption className="sr-only">{caption}</caption>
          <thead>
            <tr className="border-b border-line text-[11px] uppercase tracking-wider text-ink-faint">
              {columns.map((column, index) => {
                const sortable = Boolean(onSort && column.sortValue);
                const active = sortable && sort?.key === column.key;
                const first = index === 0 && stickyFirstColumn;
                return (
                  <th
                    key={column.key}
                    scope="col"
                    aria-sort={sortable ? (active ? (sort?.direction === "asc" ? "ascending" : "descending") : "none") : undefined}
                    className={cn(
                      "px-4 py-3 font-medium first:pl-5 last:pr-5",
                      column.align === "right" && "text-right",
                      // The cells themselves are sticky, so the header stays put
                      // in every browser that supports sticky positioning.
                      stickyHeader && "sticky top-0 z-10 bg-navy-800",
                      first && "data-table-sticky-col sticky left-0 rounded-tl-xl",
                      first && (stickyHeader ? "z-30" : "z-20"),
                      column.headerClassName,
                    )}
                  >
                    {sortable && onSort ? (
                      <button
                        type="button"
                        onClick={() => onSort(column.key)}
                        aria-label={column.headerLabel ? `Sort by ${column.headerLabel}` : undefined}
                        className="inline-flex items-center gap-1 uppercase tracking-wider transition-colors hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/60"
                      >
                        {column.header}
                        <SortIcon active={Boolean(active)} direction={sort?.direction ?? "asc"} />
                      </button>
                    ) : (
                      column.header
                    )}
                  </th>
                );
              })}
            </tr>
          </thead>
          <tbody className="divide-y divide-line [&>tr:last-child>td:first-child]:rounded-bl-xl">
            {rows.map((row) => (
              <tr key={rowKey(row)} className="data-table-row transition-colors hover:bg-navy-700/30">
                {columns.map((column, index) => (
                  <td
                    key={column.key}
                    className={cn(
                      "px-4 py-3.5 align-top first:pl-5 last:pr-5",
                      column.align === "right" && "text-right",
                      index === 0 && stickyFirstColumn && "data-table-sticky-col sticky left-0 z-10",
                      column.className,
                    )}
                  >
                    {column.render(row)}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {sort && sortNote ? (
        <p className="border-t border-line px-5 py-2 text-[11px] text-ink-faint">{sortNote}</p>
      ) : null}
    </>
  );
}
