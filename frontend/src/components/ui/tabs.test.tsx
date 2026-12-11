import { useState } from "react";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { TabPanel, Tabs } from "@/components/ui/tabs";

const ITEMS = [
  { id: "overview", label: "Overview" },
  { id: "findings", label: "Findings" },
  { id: "ownership", label: "Ownership" },
];

function Harness({ initial }: { initial: string }) {
  const [value, setValue] = useState(initial);
  return (
    <>
      <Tabs baseId="asset" items={ITEMS} value={value} onChange={setValue} label="Sections of the asset" />
      {ITEMS.map((item) => (
        <TabPanel key={item.id} baseId="asset" id={item.id} active={value === item.id}>
          {item.label} panel
        </TabPanel>
      ))}
    </>
  );
}

describe("Tabs", () => {
  it("shows the selected tab and its panel only", () => {
    render(<Harness initial="findings" />);

    expect(screen.getByRole("tab", { name: "Findings" })).toHaveAttribute("aria-selected", "true");
    expect(screen.getByRole("tab", { name: "Overview" })).toHaveAttribute("aria-selected", "false");
    expect(screen.getByRole("tabpanel")).toHaveTextContent("Findings panel");
    expect(screen.queryByText("Overview panel")).not.toBeInTheDocument();
  });

  it("selects a tab on a click", async () => {
    const user = userEvent.setup();
    render(<Harness initial="overview" />);

    await user.click(screen.getByRole("tab", { name: "Ownership" }));

    expect(screen.getByRole("tabpanel")).toHaveTextContent("Ownership panel");
  });

  it("moves between the tabs with the arrow keys, Home and End", async () => {
    const user = userEvent.setup();
    render(<Harness initial="overview" />);
    const first = screen.getByRole("tab", { name: "Overview" });

    await user.click(first);
    await user.keyboard("{ArrowRight}");
    expect(screen.getByRole("tab", { name: "Findings" })).toHaveFocus();
    await user.keyboard("{End}");
    expect(screen.getByRole("tab", { name: "Ownership" })).toHaveFocus();
    await user.keyboard("{ArrowRight}");
    expect(screen.getByRole("tab", { name: "Overview" })).toHaveFocus();
    await user.keyboard("{ArrowLeft}");
    expect(screen.getByRole("tab", { name: "Ownership" })).toHaveFocus();
    await user.keyboard("{Home}");
    expect(screen.getByRole("tab", { name: "Overview" })).toHaveFocus();
    expect(screen.getByRole("tabpanel")).toHaveTextContent("Overview panel");
  });

  it("links each tab to the panel it controls", () => {
    render(<Harness initial="overview" />);
    const tab = screen.getByRole("tab", { name: "Overview" });
    const panel = screen.getByRole("tabpanel");
    expect(tab).toHaveAttribute("aria-controls", panel.id);
    expect(panel).toHaveAttribute("aria-labelledby", tab.id);
  });
});
