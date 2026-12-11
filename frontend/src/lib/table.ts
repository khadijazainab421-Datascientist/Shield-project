import type { ReactNode } from "react";

export type SortDirection = "asc" | "desc";

export interface SortState {
  key: string;
  direction: SortDirection;
}

export type SortValue = string | number | null | undefined;

/** One column of a `DataTable`. */
export interface DataTableColumn<T> {
  key: string;
  header: ReactNode;
  /** The accessible name of the sort button, when `header` is not plain text. */
  headerLabel?: string;
  render: (row: T) => ReactNode;
  /** The value the column sorts by. A column without one cannot be sorted. */
  sortValue?: (row: T) => SortValue;
  /** The direction of the first click on the header. */
  defaultDirection?: SortDirection;
  align?: "left" | "right";
  className?: string;
  headerClassName?: string;
}

function isMissing(value: SortValue): value is null | undefined {
  return value === null || value === undefined;
}

function compare(a: Exclude<SortValue, null | undefined>, b: Exclude<SortValue, null | undefined>): number {
  if (typeof a === "number" && typeof b === "number") return a - b;
  return String(a).localeCompare(String(b), undefined, { numeric: true, sensitivity: "base" });
}

/**
 * The rows in the order of `sort`. A column without a sort value, and a row
 * whose value is missing, keep the order the rows came in: missing values are
 * always last. The sort is stable.
 */
export function sortRows<T>(
  rows: readonly T[],
  columns: readonly DataTableColumn<T>[],
  sort: SortState | null,
): T[] {
  const column = sort ? columns.find((candidate) => candidate.key === sort.key) : undefined;
  const sortValue = column?.sortValue;
  if (!sort || !sortValue) return [...rows];
  const factor = sort.direction === "asc" ? 1 : -1;
  return [...rows].sort((a, b) => {
    const left = sortValue(a);
    const right = sortValue(b);
    if (isMissing(left) || isMissing(right)) {
      if (isMissing(left) && isMissing(right)) return 0;
      return isMissing(left) ? 1 : -1;
    }
    return compare(left, right) * factor;
  });
}

/** The sort after a click on a header: the column's first direction, then the other, then none. */
export function nextSort<T>(current: SortState | null, column: DataTableColumn<T>): SortState | null {
  const first = column.defaultDirection ?? "asc";
  if (!current || current.key !== column.key) return { key: column.key, direction: first };
  if (current.direction === first) return { key: column.key, direction: first === "asc" ? "desc" : "asc" };
  return null;
}

/** What a sorted page of a longer list says about the scope of its sort. */
export const PAGE_SORT_NOTE =
  "Sorted within the rows on this page. Clear the sort to see them in the order the API returned.";
