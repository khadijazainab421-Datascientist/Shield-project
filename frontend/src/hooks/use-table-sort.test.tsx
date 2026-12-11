import { act, renderHook } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { useTableSort } from "@/hooks/use-table-sort";
import type { DataTableColumn } from "@/lib/table";

interface Row {
  id: string;
  name: string;
}

const rows: Row[] = [
  { id: "a", name: "Beta" },
  { id: "b", name: "alpha" },
  { id: "c", name: "Gamma" },
];

const columns: DataTableColumn<Row>[] = [
  { key: "name", header: "Name", render: (row) => row.name, sortValue: (row) => row.name },
  { key: "id", header: "Id", render: (row) => row.id },
];

describe("useTableSort", () => {
  it("keeps the order of the rows until a column is sorted", () => {
    const { result } = renderHook(() => useTableSort(rows, columns));

    expect(result.current.sortedRows.map((row) => row.id)).toEqual(["a", "b", "c"]);
    expect(result.current.sort).toBeNull();
  });

  it("sorts on a header click, reverses on the second, and clears on the third", () => {
    const { result } = renderHook(() => useTableSort(rows, columns));

    act(() => result.current.toggleSort("name"));
    expect(result.current.sort).toEqual({ key: "name", direction: "asc" });
    expect(result.current.sortedRows.map((row) => row.id)).toEqual(["b", "a", "c"]);

    act(() => result.current.toggleSort("name"));
    expect(result.current.sortedRows.map((row) => row.id)).toEqual(["c", "a", "b"]);

    act(() => result.current.toggleSort("name"));
    expect(result.current.sort).toBeNull();
    expect(result.current.sortedRows.map((row) => row.id)).toEqual(["a", "b", "c"]);
  });

  it("ignores a column that cannot be sorted", () => {
    const { result } = renderHook(() => useTableSort(rows, columns));

    act(() => result.current.toggleSort("id"));

    expect(result.current.sort).toBeNull();
  });

  it("sorts the rows it is given, when they change", () => {
    const { result, rerender } = renderHook(({ data }) => useTableSort(data, columns, { key: "name", direction: "asc" }), {
      initialProps: { data: rows },
    });

    expect(result.current.sortedRows.map((row) => row.id)).toEqual(["b", "a", "c"]);
    rerender({ data: [{ id: "d", name: "Aardvark" }, ...rows] });
    expect(result.current.sortedRows.map((row) => row.id)).toEqual(["d", "b", "a", "c"]);
  });
});
