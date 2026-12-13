import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { DataTable } from "@/components/ui/data-table";
import { useTableSort } from "@/hooks/use-table-sort";
import type { DataTableColumn } from "@/lib/table";

interface Row {
  id: string;
  name: string;
  count: number | null;
}

const rows: Row[] = [
  { id: "a", name: "Beta", count: 2 },
  { id: "b", name: "alpha", count: null },
  { id: "c", name: "Gamma", count: 10 },
];

const columns: DataTableColumn<Row>[] = [
  { key: "name", header: "Name", render: (row) => row.name, sortValue: (row) => row.name },
  {
    key: "count",
    header: "Count",
    headerLabel: "the count",
    render: (row) => row.count ?? "—",
    sortValue: (row) => row.count,
    defaultDirection: "desc",
    align: "right",
  },
  { key: "id", header: "Id", render: (row) => row.id },
];

function SortableTable() {
  const { sortedRows, sort, toggleSort } = useTableSort(rows, columns);
  return (
    <DataTable
      columns={columns}
      rows={sortedRows}
      rowKey={(row) => row.id}
      caption="Rows"
      sort={sort}
      onSort={toggleSort}
      sortNote="Sorted within the rows on this page."
    />
  );
}

describe("DataTable", () => {
  it("renders the rows and the columns in order", () => {
    render(<DataTable columns={columns} rows={rows} rowKey={(row) => row.id} caption="Rows" />);

    const table = screen.getByRole("table", { name: "Rows" });
    expect(within(table).getAllByRole("columnheader").map((cell) => cell.textContent)).toEqual(["Name", "Count", "Id"]);
    expect(within(table).getAllByRole("row")).toHaveLength(4);
    expect(within(table).getByText("alpha")).toBeInTheDocument();
  });

  it("shows a skeleton while it is loading, and nothing for an empty list", () => {
    const { rerender, container } = render(
      <DataTable columns={columns} rows={[]} rowKey={(row) => row.id} caption="Rows" loading skeletonRows={3} />,
    );
    expect(screen.getByLabelText("Loading Rows")).toBeInTheDocument();
    expect(screen.queryByRole("table")).not.toBeInTheDocument();

    rerender(<DataTable columns={columns} rows={[]} rowKey={(row) => row.id} caption="Rows" />);
    expect(container).toBeEmptyDOMElement();
  });

  it("keeps the first column in view while a row scrolls sideways", () => {
    render(<DataTable columns={columns} rows={rows} rowKey={(row) => row.id} caption="Rows" />);

    const firstHeader = screen.getByRole("columnheader", { name: "Name" });
    expect(firstHeader.className).toContain("sticky");
    expect(firstHeader.className).toContain("left-0");
    expect(within(screen.getByRole("table")).getByText("alpha").className).toContain("sticky");
    expect(screen.getByRole("columnheader", { name: "Count" }).className).not.toContain("sticky");
  });

  it("sorts by a column header, and says so", async () => {
    const user = userEvent.setup();
    render(<SortableTable />);

    const order = () => screen.getAllByRole("row").slice(1).map((row) => row.textContent);
    expect(order()[0]).toContain("Beta");
    expect(screen.queryByText("Sorted within the rows on this page.")).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Sort by the count" }));
    expect(order()[0]).toContain("Gamma");
    expect(screen.getByRole("columnheader", { name: /Count/ })).toHaveAttribute("aria-sort", "descending");
    expect(screen.getByText("Sorted within the rows on this page.")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Sort by the count" }));
    expect(order()).toEqual(["Beta2a", "Gamma10c", "alpha—b"]);
    expect(screen.getByRole("columnheader", { name: /Count/ })).toHaveAttribute("aria-sort", "ascending");

    await user.click(screen.getByRole("button", { name: "Sort by the count" }));
    expect(order()[0]).toContain("Beta");
    expect(screen.getByRole("columnheader", { name: /Count/ })).toHaveAttribute("aria-sort", "none");
    expect(screen.queryByText("Sorted within the rows on this page.")).not.toBeInTheDocument();
  });

  it("has no sort button on a column that cannot be sorted, or without a sort handler", () => {
    const { rerender } = render(<SortableTable />);
    expect(screen.queryByRole("button", { name: "Sort by Id" })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Name" })).toBeInTheDocument();

    rerender(<DataTable columns={columns} rows={rows} rowKey={(row) => row.id} caption="Rows" />);
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
    expect(screen.getByRole("columnheader", { name: "Name" })).not.toHaveAttribute("aria-sort");
  });
});
