import { describe, expect, it } from "vitest";
import { catalogHref, hasCatalogFilters, parseCatalogFilters, DEFAULT_CATALOG_FILTERS } from "@/lib/finding-filters";
import { ASSET_ID } from "@/test/fixtures";

const read = (query: string) => parseCatalogFilters(new URLSearchParams(query));

describe("the filters of the findings catalog", () => {
  it("has no filter without a query", () => {
    expect(read("")).toEqual(DEFAULT_CATALOG_FILTERS);
    expect(hasCatalogFilters(DEFAULT_CATALOG_FILTERS)).toBe(false);
  });

  it("reads every filter the page offers", () => {
    const filters = read(`severity=high&triage_status=in_progress&asset_id=${ASSET_ID}&detected_in_latest=false&rule_id=TLS-001`);
    expect(filters).toEqual({
      severity: "high",
      triageStatus: "in_progress",
      assetId: ASSET_ID,
      detectedInLatest: "false",
      ruleId: "TLS-001",
    });
    expect(hasCatalogFilters(filters)).toBe(true);
  });

  it("drops a value the API would refuse", () => {
    expect(read("severity=urgent&triage_status=closed&asset_id=abc&detected_in_latest=yes")).toEqual(DEFAULT_CATALOG_FILTERS);
  });

  it("cuts a rule id to the width the API accepts", () => {
    expect(read("rule_id=ABCDEFGHIJKLMNOPQRSTUVWXYZ").ruleId).toBe("ABCDEFGHIJKLMNOPQRST");
  });

  it("builds the address of a filtered catalog", () => {
    expect(catalogHref(DEFAULT_CATALOG_FILTERS)).toBe("/vulnerabilities");
    expect(catalogHref({ ...DEFAULT_CATALOG_FILTERS, severity: "high", detectedInLatest: "true" })).toBe(
      "/vulnerabilities?severity=high&detected_in_latest=true",
    );
    const query = catalogHref({ ...DEFAULT_CATALOG_FILTERS, ruleId: "TLS-001" }).split("?")[1];
    expect(read(query)).toEqual({ ...DEFAULT_CATALOG_FILTERS, ruleId: "TLS-001" });
  });
});
