import { describe, expect, it } from "vitest";
import { nextSort, sortRows, type DataTableColumn } from "@/lib/table";

interface Row {
  id: string;
  name: string;
  count: number | null;
}

const rows: Row[] = [
  { id: "a", name: "Beta", count: 2 },
  { id: "b", name: "alpha", count: null },
  { id: "c", name: "Gamma", count: 10 },
  { id: "d", name: "delta", count: 1 },
];

const columns: DataTableColumn<Row>[] = [
  { key: "name", header: "Name", render: (row) => row.name, sortValue: (row) => row.name },
  { key: "count", header: "Count", render: (row) => row.count, sortValue: (row) => row.count, defaultDirection: "desc" },
  { key: "id", header: "Id", render: (row) => row.id },
];

const ids = (result: Row[]) => result.map((row) => row.id);

describe("sorting the rows of a table", () => {
  it("keeps the order the rows came in when nothing is sorted", () => {
    expect(ids(sortRows(rows, columns, null))).toEqual(["a", "b", "c", "d"]);
    expect(sortRows(rows, columns, null)).not.toBe(rows);
  });

  it("sorts text without regard to case, ascending by default", () => {
    expect(ids(sortRows(rows, columns, { key: "name", direction: "asc" }))).toEqual(["b", "a", "d", "c"]);
  });

  it("reverses the order for a descending sort", () => {
    expect(ids(sortRows(rows, columns, { key: "name", direction: "desc" }))).toEqual(["c", "d", "a", "b"]);
  });

  it("sorts numbers by value, not by their digits", () => {
    expect(ids(sortRows(rows, columns, { key: "count", direction: "asc" }))).toEqual(["d", "a", "c", "b"]);
  });

  it("puts a missing value last in both directions", () => {
    expect(ids(sortRows(rows, columns, { key: "count", direction: "desc" }))).toEqual(["c", "a", "d", "b"]);
  });

  it("keeps the order for a column that cannot be sorted", () => {
    expect(ids(sortRows(rows, columns, { key: "id", direction: "asc" }))).toEqual(["a", "b", "c", "d"]);
    expect(ids(sortRows(rows, columns, { key: "unknown", direction: "asc" }))).toEqual(["a", "b", "c", "d"]);
  });

  it("is stable: rows with the same value keep their order", () => {
    const same = [
      { id: "1", name: "x", count: 1 },
      { id: "2", name: "x", count: 1 },
      { id: "3", name: "x", count: 1 },
    ];
    expect(ids(sortRows(same, columns, { key: "name", direction: "desc" }))).toEqual(["1", "2", "3"]);
  });
});

describe("the sort after a click on a column header", () => {
  it("starts with the column's first direction", () => {
    expect(nextSort(null, columns[0])).toEqual({ key: "name", direction: "asc" });
    expect(nextSort(null, columns[1])).toEqual({ key: "count", direction: "desc" });
  });

  it("goes to the other direction on the second click", () => {
    expect(nextSort({ key: "name", direction: "asc" }, columns[0])).toEqual({ key: "name", direction: "desc" });
    expect(nextSort({ key: "count", direction: "desc" }, columns[1])).toEqual({ key: "count", direction: "asc" });
  });

  it("clears the sort on the third click", () => {
    expect(nextSort({ key: "name", direction: "desc" }, columns[0])).toBeNull();
  });

  it("starts over when another column is clicked", () => {
    expect(nextSort({ key: "name", direction: "desc" }, columns[1])).toEqual({ key: "count", direction: "desc" });
  });
});
