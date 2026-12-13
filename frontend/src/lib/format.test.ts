import { describe, expect, it } from "vitest";
import { assetTypeLabel, formatBytes, formatDate, formatDateTime, formatDuration, initials, shortId, titleCase } from "@/lib/format";

describe("formatting dates", () => {
  it("shows a date and time for an instant", () => {
    expect(formatDateTime("2026-02-02T10:01:12Z")).toMatch(/Feb 2, 2026/);
  });

  it("shows a dash for a missing or unreadable value", () => {
    expect(formatDateTime(null)).toBe("—");
    expect(formatDateTime(undefined)).toBe("—");
    expect(formatDateTime("not a date")).toBe("—");
    expect(formatDate(null)).toBe("—");
  });
});

describe("formatting sizes and durations", () => {
  it("uses the unit a reader expects for a size", () => {
    expect(formatBytes(812)).toBe("812 B");
    expect(formatBytes(49356)).toBe("48.2 KB");
    expect(formatBytes(3 * 1024 * 1024 + 1024 * 512)).toBe("3.5 MB");
    expect(formatBytes(null)).toBe("—");
  });

  it("uses the unit a reader expects for a duration", () => {
    expect(formatDuration(850)).toBe("850 ms");
    expect(formatDuration(12_300)).toBe("12 s");
    expect(formatDuration(72_000)).toBe("1 min 12 s");
    expect(formatDuration(120_000)).toBe("2 min");
    expect(formatDuration(3_720_000)).toBe("1 h 2 min");
    expect(formatDuration(null)).toBe("—");
  });
});

describe("formatting identifiers and names", () => {
  it("shortens an identifier to its first eight characters", () => {
    expect(shortId("cccccccc-cccc-4ccc-8ccc-cccccccccccc")).toBe("cccccccc");
  });

  it("takes the initials of the first two words", () => {
    expect(initials("Test Owner")).toBe("TO");
    expect(initials("owner@example.com")).toBe("O");
    expect(initials("   ")).toBe("?");
  });

  it("capitalizes the first letter only", () => {
    expect(titleCase("false_positive")).toBe("False_positive");
    expect(titleCase("high")).toBe("High");
  });

  it("names the asset types", () => {
    expect(assetTypeLabel("website")).toBe("Website");
    expect(assetTypeLabel("web_application")).toBe("Web application");
  });
});
