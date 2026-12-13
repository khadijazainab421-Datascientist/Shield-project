import { describe, expect, it } from "vitest";
import { scanErrorText, SCAN_STATUSES, SEVERITIES, severityRank, TRIAGE_STATUSES } from "@/lib/labels";

describe("the labels of the interface", () => {
  it("lists every severity, most severe first", () => {
    expect(SEVERITIES).toEqual(["critical", "high", "medium", "low", "info"]);
    expect(SEVERITIES.map((severity) => severityRank[severity])).toEqual([5, 4, 3, 2, 1]);
  });

  it("lists every triage status the API accepts", () => {
    expect(TRIAGE_STATUSES).toEqual(["open", "in_progress", "accepted", "false_positive", "resolved"]);
  });

  it("lists every assessment status the API accepts", () => {
    expect(SCAN_STATUSES).toEqual(["queued", "running", "completed", "failed", "cancelled"]);
  });
});

describe("the reason of a failed assessment", () => {
  it("has none without a reason", () => {
    expect(scanErrorText(null)).toBeNull();
  });

  it("explains the reasons the worker records", () => {
    for (const code of ["enqueue_failed", "worker_lost", "worker_unavailable", "time_limit_exceeded", "asset_not_scannable", "internal_error"]) {
      expect(scanErrorText(code)).toMatch(/\.$/);
      expect(scanErrorText(code)).not.toContain(code);
    }
  });

  it("names a reason it does not know instead of hiding it", () => {
    expect(scanErrorText("something_new")).toBe("The assessment ended with the reason something_new.");
  });
});
