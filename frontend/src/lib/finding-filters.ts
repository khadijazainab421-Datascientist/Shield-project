import type { Severity, TriageStatus } from "@/lib/api/types";
import type { QueryReader } from "@/hooks/use-url-params";
import { SEVERITIES, TRIAGE_STATUSES } from "@/lib/labels";

/** The filters of the findings catalog. */
export interface CatalogFilters {
  severity: Severity | "";
  triageStatus: TriageStatus | "";
  assetId: string;
  /** `""` for any assessment, `"true"` for the latest one, `"false"` for an earlier one. */
  detectedInLatest: "" | "true" | "false";
  ruleId: string;
  limit: number;
  offset: number;
}

/** How many findings one page of the catalog shows. */
export const CATALOG_PAGE_SIZE = 20;

/** The width of `findings.rule_id`, the most the API accepts for the filter. */
export const RULE_ID_MAX_LENGTH = 20;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export type CatalogFilterValues = Pick<
  CatalogFilters,
  "severity" | "triageStatus" | "assetId" | "detectedInLatest" | "ruleId"
>;

export const DEFAULT_CATALOG_FILTERS: CatalogFilterValues = {
  severity: "",
  triageStatus: "",
  assetId: "",
  detectedInLatest: "",
  ruleId: "",
};

function oneOf<T extends string>(value: string, allowed: readonly T[]): T | "" {
  return (allowed as readonly string[]).includes(value) ? (value as T) : "";
}

/**
 * The filters named by a URL. A value the API would refuse is dropped, so a
 * hand-edited link shows the unfiltered catalog instead of an error.
 */
export function parseCatalogFilters(params: QueryReader): CatalogFilterValues {
  const detected = params.get("detected_in_latest") ?? "";
  const assetId = params.get("asset_id") ?? "";
  return {
    severity: oneOf(params.get("severity") ?? "", SEVERITIES),
    triageStatus: oneOf(params.get("triage_status") ?? "", TRIAGE_STATUSES),
    assetId: UUID.test(assetId) ? assetId : "",
    detectedInLatest: detected === "true" || detected === "false" ? detected : "",
    ruleId: (params.get("rule_id") ?? "").slice(0, RULE_ID_MAX_LENGTH),
  };
}

/** The catalog address that shows the given filters. */
export function catalogHref(filters: CatalogFilterValues): string {
  const params = new URLSearchParams();
  if (filters.severity) params.set("severity", filters.severity);
  if (filters.triageStatus) params.set("triage_status", filters.triageStatus);
  if (filters.assetId) params.set("asset_id", filters.assetId);
  if (filters.detectedInLatest) params.set("detected_in_latest", filters.detectedInLatest);
  if (filters.ruleId) params.set("rule_id", filters.ruleId);
  const query = params.toString();
  return query ? `/vulnerabilities?${query}` : "/vulnerabilities";
}

/** Whether any filter is set. */
export function hasCatalogFilters(filters: CatalogFilterValues): boolean {
  return Boolean(
    filters.severity || filters.triageStatus || filters.assetId || filters.detectedInLatest || filters.ruleId,
  );
}
