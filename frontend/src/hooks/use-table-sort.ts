"use client";

import { useCallback, useMemo, useState } from "react";
import { nextSort, sortRows, type DataTableColumn, type SortState } from "@/lib/table";

/**
 * The rows of a table in the order of the active sort, and the click handler
 * for its column headers. Without a sort the rows keep the order they came in,
 * which for every list is the order the API returned.
 */
export function useTableSort<T>(
  rows: readonly T[],
  columns: readonly DataTableColumn<T>[],
  initial: SortState | null = null,
) {
  const [sort, setSort] = useState<SortState | null>(initial);
  const sortedRows = useMemo(() => sortRows(rows, columns, sort), [rows, columns, sort]);

  const toggleSort = useCallback(
    (key: string) => {
      const column = columns.find((candidate) => candidate.key === key);
      if (!column?.sortValue) return;
      setSort((current) => nextSort(current, column));
    },
    [columns],
  );

  return { sortedRows, sort, toggleSort, setSort };
}
