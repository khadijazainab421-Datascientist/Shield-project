"use client";

import { useEffect, useRef, useState } from "react";
import { RefreshCw, Search } from "lucide-react";
import { CveNotice } from "@/components/findings/cve-notice";
import { FindingTable } from "@/components/findings/finding-table";
import { SeverityCountsRow } from "@/components/findings/severity-counts";
import { useSession } from "@/components/providers/session-provider";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardBody } from "@/components/ui/card";
import { Input, Select } from "@/components/ui/input";
import { PageHeader } from "@/components/ui/page-header";
import { Pagination } from "@/components/ui/pagination";
import { Skeleton } from "@/components/ui/skeleton";
import { AuthRequired, EmptyState, ErrorState } from "@/components/ui/states";
import { useAssetOptions } from "@/hooks/use-asset-options";
import { useFindingCatalog, useFindingSummary } from "@/hooks/use-findings";
import { offsetParam, readOffset, useUrlParams } from "@/hooks/use-url-params";
import { ApiError } from "@/lib/api/client";
import type { SeverityCounts } from "@/lib/api/types";
import {
  CATALOG_PAGE_SIZE,
  hasCatalogFilters,
  parseCatalogFilters,
  RULE_ID_MAX_LENGTH,
} from "@/lib/finding-filters";
import { SEVERITIES, severityLabels, TRIAGE_STATUSES, triageLabels } from "@/lib/labels";
import { PAGE_SORT_NOTE } from "@/lib/table";

const PAGE_SIZE = CATALOG_PAGE_SIZE;

/** How long the rule filter waits for the typing to pause before it is applied. */
const RULE_FILTER_DELAY_MS = 300;

function SummaryBlock({ title, description, counts }: { title: string; description: string; counts: SeverityCounts }) {
  return (
    <div>
      <p className="text-[11px] font-medium uppercase tracking-wider text-ink-faint">{title}</p>
      <p className="mt-0.5 text-xs text-ink-muted">{description}</p>
      <div className="mt-2">
        <SeverityCountsRow counts={counts} />
      </div>
    </div>
  );
}

/** The organization's current counts, or those of the asset the list is filtered by. */
function PostureSummary({
  state,
  assetHostname,
}: {
  state: ReturnType<typeof useFindingSummary>;
  assetHostname: string | null;
}) {
  if (state.status === "loading" || state.status === "idle") {
    return (
      <Card className="mb-4">
        <CardBody className="grid gap-5 lg:grid-cols-3" aria-busy="true" aria-label="Loading the current counts">
          {[0, 1, 2].map((block) => (
            <Skeleton key={block} className="h-20 w-full" />
          ))}
        </CardBody>
      </Card>
    );
  }
  if (state.status === "error" || !state.data) {
    return (
      <Card className="mb-4">
        <CardBody className="flex flex-wrap items-center gap-3">
          <p className="text-xs text-danger" role="alert">
            {state.error instanceof ApiError ? state.error.message : "The current counts could not be loaded."}
          </p>
          <Button variant="secondary" size="sm" onClick={state.reload}>
            Try again
          </Button>
        </CardBody>
      </Card>
    );
  }

  const data = state.data;
  const scope = assetHostname ? `the latest assessment of ${assetHostname}` : "the latest assessment of each asset";
  return (
    <Card className="mb-4">
      <CardBody className="grid gap-5 lg:grid-cols-3">
        <div>
          <p className="text-[11px] font-medium uppercase tracking-wider text-ink-faint">Posture score</p>
          <div className="mt-1 flex items-center gap-2">
            <p className="text-3xl font-semibold tracking-tight text-white">{data.posture_score}</p>
            {data.provisional ? <Badge tone="warning">Provisional</Badge> : null}
          </div>
          <p className="mt-1 text-xs leading-relaxed text-ink-muted">{data.formula}</p>
        </div>
        <SummaryBlock
          title="Open risk"
          description={`Detected in ${scope} and still open or in progress.`}
          counts={data.open_risk}
        />
        <SummaryBlock
          title="Not detected in the latest assessment"
          description="Seen by an earlier assessment only."
          counts={data.not_detected_in_latest}
        />
      </CardBody>
    </Card>
  );
}

/**
 * `/vulnerabilities`: the findings of the organization, with the filters in
 * the URL. The list is what `GET /findings` returns for those filters; the
 * counts above it are the API's current counts and are not narrowed by the
 * severity, triage or rule filters.
 */
export function FindingsView() {
  const { status } = useSession();
  const signedIn = status === "authenticated";
  const { params, setParams } = useUrlParams();

  const filters = parseCatalogFilters(params);
  const offset = readOffset(params, PAGE_SIZE);
  const findings = useFindingCatalog({ ...filters, limit: PAGE_SIZE, offset }, signedIn);
  const assets = useAssetOptions(signedIn, filters.assetId);
  const summary = useFindingSummary(filters.assetId, signedIn);
  const page = findings.data;

  // The rule filter is typed, so the text stays in the field while the URL
  // (and with it the request) follows after a pause in typing. Leaving the
  // field applies what was typed at once; there is then no timer left that
  // could write an older value back.
  const [ruleDraft, setRuleDraft] = useState(filters.ruleId);
  const ruleFocused = useRef(false);
  const ruleTimer = useRef<number | null>(null);

  const applyRule = (value: string) => {
    if (ruleTimer.current !== null) {
      window.clearTimeout(ruleTimer.current);
      ruleTimer.current = null;
    }
    setParams({ rule_id: value || null, offset: null });
  };

  useEffect(() => {
    if (!ruleFocused.current) setRuleDraft(filters.ruleId);
  }, [filters.ruleId]);

  useEffect(
    () => () => {
      if (ruleTimer.current !== null) window.clearTimeout(ruleTimer.current);
    },
    [],
  );

  const filtered = hasCatalogFilters(filters);
  const clearFilters = () =>
    setParams({ severity: null, triage_status: null, asset_id: null, detected_in_latest: null, rule_id: null, offset: null });
  const assetHostname = assets.options.find((asset) => asset.id === filters.assetId)?.hostname ?? null;

  return (
    <>
      <PageHeader
        title="Vulnerabilities"
        description="Weaknesses found by assessments, with the evidence behind each one and its triage status."
        actions={
          signedIn ? (
            <Button
              variant="secondary"
              icon={<RefreshCw className="h-4 w-4" />}
              onClick={findings.reload}
              loading={findings.refreshing}
              disabled={findings.status === "loading"}
            >
              Refresh
            </Button>
          ) : undefined
        }
      />

      {!signedIn ? (
        <Card>
          <AuthRequired feature="Findings" />
        </Card>
      ) : (
        <>
          <CveNotice />
          <PostureSummary state={summary} assetHostname={assetHostname} />

          <div className="mb-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
            <Select
              value={filters.severity}
              onChange={(event) => setParams({ severity: event.target.value, offset: null })}
              aria-label="Filter by severity"
            >
              <option value="">All severities</option>
              {SEVERITIES.map((value) => (
                <option key={value} value={value}>
                  {severityLabels[value]}
                </option>
              ))}
            </Select>
            <Select
              value={filters.triageStatus}
              onChange={(event) => setParams({ triage_status: event.target.value, offset: null })}
              aria-label="Filter by triage status"
            >
              <option value="">All triage statuses</option>
              {TRIAGE_STATUSES.map((value) => (
                <option key={value} value={value}>
                  {triageLabels[value]}
                </option>
              ))}
            </Select>
            <Select
              value={filters.assetId}
              onChange={(event) => setParams({ asset_id: event.target.value, offset: null })}
              aria-label="Filter by asset"
            >
              <option value="">All assets</option>
              {assets.options.map((asset) => (
                <option key={asset.id} value={asset.id}>
                  {asset.hostname}
                </option>
              ))}
            </Select>
            <Select
              value={filters.detectedInLatest}
              onChange={(event) => setParams({ detected_in_latest: event.target.value, offset: null })}
              aria-label="Filter by the assessment a finding was detected in"
            >
              <option value="">Any assessment</option>
              <option value="true">Detected in the latest assessment</option>
              <option value="false">Not detected in the latest assessment</option>
            </Select>
            <div className="relative">
              <Search
                className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-ink-faint"
                aria-hidden
              />
              <Input
                value={ruleDraft}
                onChange={(event) => {
                  const value = event.target.value;
                  setRuleDraft(value);
                  if (ruleTimer.current !== null) window.clearTimeout(ruleTimer.current);
                  ruleTimer.current = window.setTimeout(() => applyRule(value), RULE_FILTER_DELAY_MS);
                }}
                onFocus={() => {
                  ruleFocused.current = true;
                }}
                onBlur={() => {
                  ruleFocused.current = false;
                  applyRule(ruleDraft);
                }}
                placeholder="Rule, e.g. TLS-001"
                aria-label="Filter by rule id"
                maxLength={RULE_ID_MAX_LENGTH}
                autoComplete="off"
                className="pl-9"
              />
            </div>
          </div>

          <Card>
            {findings.status === "error" ? (
              <ErrorState title="The findings could not be loaded" error={findings.error} onRetry={findings.reload} />
            ) : findings.status === "loading" ? (
              <FindingTable findings={[]} loading caption="Findings" />
            ) : page && page.items.length === 0 ? (
              filtered ? (
                <EmptyState
                  title="No findings match these filters"
                  description="Try another filter, or clear them all."
                  action={
                    <Button variant="secondary" size="sm" onClick={clearFilters}>
                      Clear filters
                    </Button>
                  }
                />
              ) : (
                <EmptyState
                  title="No findings yet"
                  description="Findings appear here after an assessment of a verified asset completes."
                />
              )
            ) : (
              <FindingTable findings={page?.items ?? []} caption="Findings" sortNote={PAGE_SORT_NOTE} />
            )}

            {page && page.total > 0 ? (
              <Pagination
                offset={offset}
                limit={PAGE_SIZE}
                total={page.total}
                count={page.items.length}
                onOffsetChange={(next) => setParams({ offset: offsetParam(next) })}
              />
            ) : null}
          </Card>

          {summary.data && summary.data.from_deleted_assets > 0 ? (
            <p className="mt-3 text-xs text-ink-faint">
              {summary.data.from_deleted_assets}{" "}
              {summary.data.from_deleted_assets === 1 ? "finding belongs" : "findings belong"} to deleted assets and
              keep the hostname they had.
            </p>
          ) : null}
        </>
      )}
    </>
  );
}
