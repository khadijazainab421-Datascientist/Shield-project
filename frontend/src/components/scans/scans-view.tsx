"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { Plus, RefreshCw } from "lucide-react";
import { ScanTable } from "@/components/scans/scan-table";
import { StartScanDialog } from "@/components/scans/start-scan-dialog";
import { useSession } from "@/components/providers/session-provider";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Select } from "@/components/ui/input";
import { PageHeader } from "@/components/ui/page-header";
import { Pagination } from "@/components/ui/pagination";
import { PollingNotice } from "@/components/ui/polling-notice";
import { AuthRequired, EmptyState, ErrorState } from "@/components/ui/states";
import { useAssetOptions } from "@/hooks/use-asset-options";
import { usePoll } from "@/hooks/use-poll";
import { isActiveScan, useScans } from "@/hooks/use-scans";
import { offsetParam, readOffset, useUrlParams } from "@/hooks/use-url-params";
import type { ScanStatus } from "@/lib/api/types";
import { SCAN_STATUSES, scanStatusLabels } from "@/lib/labels";
import { PAGE_SORT_NOTE } from "@/lib/table";

const PAGE_SIZE = 20;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function validStatus(value: string): ScanStatus | "" {
  return (SCAN_STATUSES as readonly string[]).includes(value) ? (value as ScanStatus) : "";
}

/**
 * `/website-scans`: every assessment of the organization, newest first, with
 * its status, what it found, and its timing as the worker stored them. The
 * status and asset filters are in the URL. The page follows an assessment
 * that is queued or running.
 */
export function ScansView() {
  const router = useRouter();
  const { status, can } = useSession();
  const signedIn = status === "authenticated";
  const canCreate = can("scan.create");
  const { params, setParams } = useUrlParams();

  const statusFilter = validStatus(params.get("status") ?? "");
  const rawAsset = params.get("asset_id") ?? "";
  const assetFilter = UUID.test(rawAsset) ? rawAsset : "";
  const offset = readOffset(params, PAGE_SIZE);

  const scans = useScans({ status: statusFilter, assetId: assetFilter, limit: PAGE_SIZE, offset }, signedIn);
  const assets = useAssetOptions(signedIn, assetFilter);
  const page = scans.data;
  const polling = usePoll(scans, signedIn && (page?.items.some(isActiveScan) ?? false));
  const [startOpen, setStartOpen] = useState(false);

  const filtersActive = Boolean(statusFilter || assetFilter);
  const clearFilters = () => setParams({ status: null, asset_id: null, offset: null });

  return (
    <>
      <PageHeader
        title="Website Scans"
        description="Configuration assessments of verified websites. Each assessment checks the HTTPS, TLS, headers, cookies, content, metadata and DNS configuration of the hostnames in its scope."
        actions={
          signedIn ? (
            <>
              <Button
                variant="secondary"
                icon={<RefreshCw className="h-4 w-4" />}
                onClick={scans.reload}
                loading={scans.refreshing}
                disabled={scans.status === "loading"}
              >
                Refresh
              </Button>
              {canCreate ? (
                <Button icon={<Plus className="h-4 w-4" />} onClick={() => setStartOpen(true)}>
                  Start assessment
                </Button>
              ) : null}
            </>
          ) : undefined
        }
      />

      {!signedIn ? (
        <Card>
          <AuthRequired feature="Assessments" />
        </Card>
      ) : (
        <>
          {polling ? <PollingNotice>An assessment is in progress</PollingNotice> : null}

          <div className="mb-4 flex flex-col gap-3 sm:flex-row">
            <Select
              value={statusFilter}
              onChange={(event) => setParams({ status: event.target.value, offset: null })}
              aria-label="Filter by status"
              className="sm:w-48"
            >
              <option value="">All statuses</option>
              {SCAN_STATUSES.map((value) => (
                <option key={value} value={value}>
                  {scanStatusLabels[value]}
                </option>
              ))}
            </Select>
            <Select
              value={assetFilter}
              onChange={(event) => setParams({ asset_id: event.target.value, offset: null })}
              aria-label="Filter by asset"
              className="sm:w-72"
            >
              <option value="">All assets</option>
              {assets.options.map((asset) => (
                <option key={asset.id} value={asset.id}>
                  {asset.hostname}
                </option>
              ))}
            </Select>
            {assets.total !== null && assets.total > assets.options.length ? (
              <p className="self-center text-xs text-ink-faint">
                The first {assets.options.length} of {assets.total} assets are listed.
              </p>
            ) : null}
          </div>

          <Card>
            {scans.status === "error" ? (
              <ErrorState title="The assessments could not be loaded" error={scans.error} onRetry={scans.reload} />
            ) : scans.status === "loading" ? (
              <ScanTable scans={[]} loading caption="Assessments" />
            ) : page && page.items.length === 0 ? (
              filtersActive ? (
                <EmptyState
                  title="No assessments match these filters"
                  description="Try another status or asset, or clear the filters."
                  action={
                    <Button variant="secondary" size="sm" onClick={clearFilters}>
                      Clear filters
                    </Button>
                  }
                />
              ) : (
                <EmptyState
                  title="No assessments yet"
                  description="Start an assessment of a verified asset. Its progress, what it found and its history appear here."
                  action={
                    canCreate ? (
                      <Button size="sm" icon={<Plus className="h-4 w-4" />} onClick={() => setStartOpen(true)}>
                        Start assessment
                      </Button>
                    ) : undefined
                  }
                />
              )
            ) : (
              <ScanTable scans={page?.items ?? []} caption="Assessments" sortNote={PAGE_SORT_NOTE} />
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
        </>
      )}

      {startOpen ? (
        <StartScanDialog onClose={() => setStartOpen(false)} onStarted={(scan) => router.push(`/website-scans/${scan.id}`)} />
      ) : null}
    </>
  );
}
