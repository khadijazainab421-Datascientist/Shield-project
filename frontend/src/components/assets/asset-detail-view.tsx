"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { ArrowLeft, Pencil, Play, RefreshCw, ShieldCheck, Trash2 } from "lucide-react";
import { DeleteAssetDialog } from "@/components/assets/delete-asset-dialog";
import { EditAssetDialog } from "@/components/assets/edit-asset-dialog";
import { VerifyAssetDialog } from "@/components/assets/verify-asset-dialog";
import { FindingTable } from "@/components/findings/finding-table";
import { SeverityCountsRow } from "@/components/findings/severity-counts";
import { ScanTable } from "@/components/scans/scan-table";
import { StartScanDialog } from "@/components/scans/start-scan-dialog";
import { useSession } from "@/components/providers/session-provider";
import { Badge, VerificationBadge, VerificationStateBadge } from "@/components/ui/badge";
import { Breadcrumb } from "@/components/ui/breadcrumb";
import { Button } from "@/components/ui/button";
import { ButtonLink } from "@/components/ui/button-link";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { DataTable } from "@/components/ui/data-table";
import { DescriptionList, DescriptionRow } from "@/components/ui/description-list";
import { Select } from "@/components/ui/input";
import { PageHeader } from "@/components/ui/page-header";
import { Pagination } from "@/components/ui/pagination";
import { PollingNotice } from "@/components/ui/polling-notice";
import { Skeleton } from "@/components/ui/skeleton";
import { AuthRequired, EmptyState, ErrorState } from "@/components/ui/states";
import { TabPanel, Tabs } from "@/components/ui/tabs";
import { useAsset, useAssetComponents, useAssetVerifications } from "@/hooks/use-assets";
import { useFindingCatalog, useFindingSummary } from "@/hooks/use-findings";
import { usePoll } from "@/hooks/use-poll";
import { isActiveScan, useAssetScans } from "@/hooks/use-scans";
import { useTableSort } from "@/hooks/use-table-sort";
import { useUrlParams } from "@/hooks/use-url-params";
import { ApiError } from "@/lib/api/client";
import type { AssetComponentOut, AssetOut, VerificationOut } from "@/lib/api/types";
import { evidenceLines } from "@/lib/evidence";
import { DEFAULT_CATALOG_FILTERS } from "@/lib/finding-filters";
import { assetTypeLabel, formatDateTime } from "@/lib/format";
import { verificationMethodLabels } from "@/lib/labels";
import { notFoundError } from "@/lib/not-found";
import { PAGE_SORT_NOTE, type DataTableColumn } from "@/lib/table";

const PAGE_SIZE = 20;
const TAB_IDS = ["overview", "assessments", "findings", "technologies", "ownership"] as const;
type TabId = (typeof TAB_IDS)[number];

const TABS: { id: TabId; label: string }[] = [
  { id: "overview", label: "Overview" },
  { id: "assessments", label: "Assessments" },
  { id: "findings", label: "Findings" },
  { id: "technologies", label: "Technologies" },
  { id: "ownership", label: "Ownership" },
];

function tabFrom(value: string | null): TabId {
  return (TAB_IDS as readonly string[]).includes(value ?? "") ? (value as TabId) : "overview";
}

const componentColumns: readonly DataTableColumn<AssetComponentOut>[] = [
  {
    key: "category",
    header: "Category",
    render: (row) => <span className="text-ink">{row.category}</span>,
    sortValue: (row) => row.category,
  },
  {
    key: "name",
    header: "Name",
    render: (row) => <span className="font-medium text-ink">{row.name}</span>,
    sortValue: (row) => row.name,
  },
  {
    key: "version",
    header: "Version",
    render: (row) =>
      row.version ? <span className="font-mono text-xs text-ink">{row.version}</span> : <span className="text-ink-faint">—</span>,
    sortValue: (row) => row.version,
  },
  {
    key: "source",
    header: "Detected by",
    render: (row) => <span className="font-mono text-xs text-ink-muted">{row.detection_source}</span>,
    sortValue: (row) => row.detection_source,
  },
  {
    key: "current",
    header: "In latest",
    headerLabel: "detected in the latest assessment",
    render: (row) => (row.current ? <Badge tone="success">Yes</Badge> : <Badge tone="neutral">No</Badge>),
    sortValue: (row) => (row.current ? 1 : 0),
    defaultDirection: "desc",
  },
  {
    key: "last_seen",
    header: "Last seen",
    render: (row) => (
      <span className="whitespace-nowrap text-xs text-ink-muted">{formatDateTime(row.last_seen_at)}</span>
    ),
    sortValue: (row) => row.last_seen_at,
    defaultDirection: "desc",
  },
  {
    key: "evidence",
    header: "Evidence",
    render: (row) => {
      const lines = evidenceLines(row.evidence);
      if (lines.length === 0) return <span className="text-ink-faint">—</span>;
      return (
        <details>
          <summary className="cursor-pointer text-xs text-ink-muted transition-colors hover:text-ink">Show</summary>
          <ul className="mt-1 space-y-0.5">
            {lines.map((line, index) => (
              <li key={index} className="max-w-xs break-all font-mono text-[11px] leading-relaxed text-ink-muted">
                {line}
              </li>
            ))}
          </ul>
        </details>
      );
    },
  },
];

const verificationColumns: readonly DataTableColumn<VerificationOut>[] = [
  {
    key: "method",
    header: "Method",
    render: (row) => <span className="text-ink">{verificationMethodLabels[row.method]}</span>,
    sortValue: (row) => verificationMethodLabels[row.method],
  },
  {
    key: "status",
    header: "Status",
    render: (row) => <VerificationStateBadge status={row.status} />,
    sortValue: (row) => row.status,
  },
  {
    key: "issued",
    header: "Issued",
    render: (row) => (
      <span className="whitespace-nowrap text-xs text-ink-muted">{formatDateTime(row.issued_at)}</span>
    ),
    sortValue: (row) => row.issued_at,
    defaultDirection: "desc",
  },
  {
    key: "expires",
    header: "Expires",
    render: (row) => (
      <span className="whitespace-nowrap text-xs text-ink-muted">{formatDateTime(row.expires_at)}</span>
    ),
    sortValue: (row) => row.expires_at,
    defaultDirection: "desc",
  },
  {
    key: "verified",
    header: "Verified",
    render: (row) => (
      <span className="whitespace-nowrap text-xs text-ink-muted">{formatDateTime(row.verified_at)}</span>
    ),
    sortValue: (row) => row.verified_at,
    defaultDirection: "desc",
  },
  {
    key: "attempts",
    header: "Attempts",
    align: "right",
    render: (row) => (
      <span className="whitespace-nowrap tabular-nums text-ink-muted">
        {row.attempt_count} used · {row.attempts_remaining} left
      </span>
    ),
    sortValue: (row) => row.attempt_count,
    defaultDirection: "desc",
  },
  {
    key: "reason",
    header: "Reason",
    render: (row) =>
      row.failure_reason ? (
        <span className="font-mono text-xs text-ink-muted">{row.failure_reason}</span>
      ) : (
        <span className="text-ink-faint">—</span>
      ),
    sortValue: (row) => row.failure_reason,
  },
];

function OverviewTab({ asset, enabled }: { asset: AssetOut; enabled: boolean }) {
  const summary = useFindingSummary(asset.id, enabled);
  const counts = summary.data;
  return (
    <div className="grid gap-6 lg:grid-cols-2">
      <Card>
        <CardHeader title="Details" />
        <CardBody>
          <DescriptionList>
            <DescriptionRow label="Target">
              <span className="font-mono text-xs">
                {asset.scheme}://{asset.hostname}
              </span>
            </DescriptionRow>
            <DescriptionRow label="Type">{assetTypeLabel(asset.type)}</DescriptionRow>
            <DescriptionRow label="Ownership">
              <span className="flex flex-wrap items-center gap-2">
                <VerificationBadge status={asset.verification_status} />
                {asset.verification_method ? (
                  <span className="text-xs text-ink-muted">{verificationMethodLabels[asset.verification_method]}</span>
                ) : null}
              </span>
            </DescriptionRow>
            <DescriptionRow label="Scannable">{asset.scannable ? "Yes" : "No"}</DescriptionRow>
            <DescriptionRow label="Added">{formatDateTime(asset.created_at)}</DescriptionRow>
            <DescriptionRow label="Verified">{formatDateTime(asset.verified_at)}</DescriptionRow>
            <DescriptionRow label="Attested">{formatDateTime(asset.attested_at)}</DescriptionRow>
            <DescriptionRow label="Notes">
              {asset.notes ? <span className="whitespace-pre-line">{asset.notes}</span> : "—"}
            </DescriptionRow>
          </DescriptionList>
        </CardBody>
      </Card>

      <Card>
        <CardHeader title="Current counts" description="The API's counts for this asset. Nothing here is recalculated." />
        <CardBody>
          {summary.status === "loading" || summary.status === "idle" ? (
            <div className="space-y-3" aria-busy="true" aria-label="Loading the current counts">
              <Skeleton className="h-8 w-24" />
              <Skeleton className="h-6 w-full" />
            </div>
          ) : summary.status === "error" || !counts ? (
            <ErrorState title="The current counts could not be loaded" error={summary.error} onRetry={summary.reload} />
          ) : (
            <div className="space-y-5">
              <div>
                <p className="text-[11px] font-medium uppercase tracking-wider text-ink-faint">Posture score</p>
                <div className="mt-1 flex items-center gap-2">
                  <p className="text-3xl font-semibold tracking-tight text-white">{counts.posture_score}</p>
                  {counts.provisional ? <Badge tone="warning">Provisional</Badge> : null}
                </div>
                <p className="mt-1 text-xs leading-relaxed text-ink-muted">{counts.formula}</p>
              </div>
              <div>
                <p className="text-[11px] font-medium uppercase tracking-wider text-ink-faint">Open risk</p>
                <p className="mt-0.5 text-xs text-ink-muted">
                  Detected in the latest assessment of this asset and still open or in progress.
                </p>
                <div className="mt-2">
                  <SeverityCountsRow counts={counts.open_risk} />
                </div>
              </div>
              <div>
                <p className="text-[11px] font-medium uppercase tracking-wider text-ink-faint">
                  Not detected in the latest assessment
                </p>
                <div className="mt-2">
                  <SeverityCountsRow counts={counts.not_detected_in_latest} />
                </div>
              </div>
            </div>
          )}
        </CardBody>
      </Card>
    </div>
  );
}

/**
 * `/assets/[id]`: one asset with its assessments, its findings, the
 * technologies detected on it, and its ownership history. The selected tab
 * and the technology filter are in the URL.
 */
export function AssetDetailView({ assetId }: { assetId: string }) {
  const router = useRouter();
  const { status, can } = useSession();
  const signedIn = status === "authenticated";
  const canVerify = can("asset.verify");
  const canScan = can("scan.create");
  const canUpdate = can("asset.update");
  const canDelete = can("asset.delete");
  const { params, setParams } = useUrlParams();

  const asset = useAsset(assetId, signedIn);
  const data = asset.data;
  const loaded = signedIn && data !== null;
  const tab = tabFrom(params.get("tab"));
  const currentOnly = params.get("components") === "current";

  const [offsets, setOffsets] = useState<Partial<Record<TabId, number>>>({});
  const offsetOf = (id: TabId) => offsets[id] ?? 0;
  const setOffsetOf = (id: TabId, next: number) => setOffsets((current) => ({ ...current, [id]: next }));

  const scans = useAssetScans(assetId, { limit: PAGE_SIZE, offset: offsetOf("assessments") }, loaded && tab === "assessments");
  const findings = useFindingCatalog(
    { ...DEFAULT_CATALOG_FILTERS, assetId, limit: PAGE_SIZE, offset: offsetOf("findings") },
    loaded && tab === "findings",
  );
  const components = useAssetComponents(
    assetId,
    { current: currentOnly, limit: PAGE_SIZE, offset: offsetOf("technologies") },
    loaded && tab === "technologies",
  );
  const verifications = useAssetVerifications(
    assetId,
    { limit: PAGE_SIZE, offset: offsetOf("ownership") },
    loaded && tab === "ownership",
  );

  const scanPage = scans.data;
  const polling = usePoll(
    scans,
    loaded && tab === "assessments" && (scanPage?.items.some(isActiveScan) ?? false),
  );
  // The technologies and the ownership history are sorted within the rows of
  // the page, as the assessments and the findings are.
  const componentSort = useTableSort(components.data?.items ?? [], componentColumns);
  const verificationSort = useTableSort(verifications.data?.items ?? [], verificationColumns);

  const [verifying, setVerifying] = useState(false);
  const [editing, setEditing] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [startOpen, setStartOpen] = useState(false);

  const notFound = asset.error instanceof ApiError && asset.error.status === 404;
  const needsVerification = data !== null && data.verification_status !== "verified";

  const header = (
    <>
      <Breadcrumb items={[{ label: "Assets", href: "/assets" }, { label: data?.hostname ?? "Asset" }]} />
      <PageHeader
        title={data?.name ?? "Asset"}
        badge={
          data ? (
            <span className="flex flex-wrap items-center gap-1.5">
              <VerificationBadge status={data.verification_status} />
              {data.scannable ? <Badge tone="info">Scannable</Badge> : null}
            </span>
          ) : undefined
        }
        description={data ? `${data.scheme}://${data.hostname}` : undefined}
        actions={
          signedIn ? (
            <>
              <ButtonLink href="/assets" variant="ghost">
                <ArrowLeft className="h-4 w-4" />
                All assets
              </ButtonLink>
              <Button
                variant="secondary"
                icon={<RefreshCw className="h-4 w-4" />}
                onClick={asset.reload}
                loading={asset.refreshing}
                disabled={asset.status === "loading"}
              >
                Refresh
              </Button>
              {data && needsVerification && canVerify ? (
                <Button icon={<ShieldCheck className="h-4 w-4" />} onClick={() => setVerifying(true)}>
                  Verify ownership
                </Button>
              ) : null}
              {data?.scannable && canScan ? (
                <Button icon={<Play className="h-4 w-4" />} onClick={() => setStartOpen(true)}>
                  Start assessment
                </Button>
              ) : null}
              {data && canUpdate ? (
                <Button variant="secondary" icon={<Pencil className="h-4 w-4" />} onClick={() => setEditing(true)}>
                  Edit
                </Button>
              ) : null}
              {data && canDelete ? (
                <Button
                  variant="ghost"
                  icon={<Trash2 className="h-4 w-4" />}
                  onClick={() => setDeleting(true)}
                  aria-label="Delete asset"
                  className="text-ink-faint hover:text-danger"
                >
                  Delete
                </Button>
              ) : null}
            </>
          ) : undefined
        }
      />
    </>
  );

  if (!signedIn) {
    return (
      <>
        {header}
        <Card>
          <AuthRequired feature="Assets" />
        </Card>
      </>
    );
  }

  if (asset.status === "error") {
    return (
      <>
        {header}
        <Card>
          <ErrorState
            title={notFound ? "Asset not found" : "The asset could not be loaded"}
            error={notFound ? notFoundError("asset") : asset.error}
            onRetry={notFound ? undefined : asset.reload}
          />
        </Card>
      </>
    );
  }

  if (!data) {
    return (
      <>
        {header}
        <Card>
          <CardBody className="space-y-3" aria-busy="true" aria-label="Loading the asset">
            {[0, 1, 2, 3, 4].map((row) => (
              <Skeleton key={row} className="h-6 w-full" />
            ))}
          </CardBody>
        </Card>
      </>
    );
  }

  const findingPage = findings.data;
  const componentPage = components.data;
  const verificationPage = verifications.data;

  return (
    <>
      {header}

      <Tabs
        baseId="asset"
        items={TABS}
        value={tab}
        onChange={(id) => setParams({ tab: id === "overview" ? null : id })}
        label="Sections of the asset"
        className="mb-6"
      />

      <TabPanel baseId="asset" id="overview" active={tab === "overview"}>
        <OverviewTab asset={data} enabled={tab === "overview"} />
      </TabPanel>

      <TabPanel baseId="asset" id="assessments" active={tab === "assessments"}>
        {polling ? <PollingNotice>An assessment of this asset is in progress</PollingNotice> : null}
        <Card>
          <CardHeader
            title="Assessments"
            description="Every assessment whose approved scope contains this asset, newest first."
          />
          {scans.status === "error" ? (
            <ErrorState title="The assessments could not be loaded" error={scans.error} onRetry={scans.reload} />
          ) : scans.status === "loading" ? (
            <ScanTable scans={[]} loading caption="Assessments of the asset" />
          ) : scanPage && scanPage.total === 0 ? (
            <EmptyState
              title="No assessments yet"
              description={
                data.scannable
                  ? "Start an assessment of this asset. Its progress and what it found appear here."
                  : "This asset must pass ownership verification before it can be assessed."
              }
              action={
                data.scannable && canScan ? (
                  <Button size="sm" icon={<Play className="h-4 w-4" />} onClick={() => setStartOpen(true)}>
                    Start assessment
                  </Button>
                ) : undefined
              }
            />
          ) : (
            <ScanTable scans={scanPage?.items ?? []} caption="Assessments of the asset" sortNote={PAGE_SORT_NOTE} />
          )}
          {scanPage && scanPage.total > 0 ? (
            <Pagination
              offset={offsetOf("assessments")}
              limit={PAGE_SIZE}
              total={scanPage.total}
              count={scanPage.items.length}
              onOffsetChange={(next) => setOffsetOf("assessments", next)}
            />
          ) : null}
        </Card>
      </TabPanel>

      <TabPanel baseId="asset" id="findings" active={tab === "findings"}>
        <Card>
          <CardHeader
            title="Findings"
            description="Every finding of this asset, including those a later assessment no longer detects."
            action={
              <ButtonLink href={`/vulnerabilities?asset_id=${data.id}`} variant="ghost" size="sm">
                Open in the catalog
              </ButtonLink>
            }
          />
          {findings.status === "error" ? (
            <ErrorState title="The findings could not be loaded" error={findings.error} onRetry={findings.reload} />
          ) : findings.status === "loading" ? (
            <FindingTable findings={[]} loading caption="Findings of the asset" />
          ) : findingPage && findingPage.total === 0 ? (
            <EmptyState
              title="No findings"
              description="This asset has no finding yet. Findings are stored when an assessment finishes."
            />
          ) : (
            <FindingTable findings={findingPage?.items ?? []} caption="Findings of the asset" sortNote={PAGE_SORT_NOTE} />
          )}
          {findingPage && findingPage.total > 0 ? (
            <Pagination
              offset={offsetOf("findings")}
              limit={PAGE_SIZE}
              total={findingPage.total}
              count={findingPage.items.length}
              onOffsetChange={(next) => setOffsetOf("findings", next)}
            />
          ) : null}
        </Card>
      </TabPanel>

      <TabPanel baseId="asset" id="technologies" active={tab === "technologies"}>
        <div className="mb-4 sm:w-72">
          <Select
            value={currentOnly ? "current" : "all"}
            onChange={(event) => setParams({ components: event.target.value === "current" ? "current" : null })}
            aria-label="Filter the technologies"
          >
            <option value="all">All detections</option>
            <option value="current">Detected in the latest assessment</option>
          </Select>
        </div>
        <Card>
          <CardHeader
            title="Technologies"
            description="What the scanner identified from the responses of an assessment. A technology is informational and is never a finding."
          />
          {components.status === "error" ? (
            <ErrorState title="The technologies could not be loaded" error={components.error} onRetry={components.reload} />
          ) : components.status === "loading" ? (
            <DataTable
              columns={componentColumns}
              rows={[]}
              rowKey={(row) => row.id}
              caption="Technologies detected on the asset"
              loading
            />
          ) : componentPage && componentPage.total === 0 ? (
            <EmptyState
              title="No technologies detected"
              description={
                currentOnly
                  ? "The latest assessment of this asset identified none. Choose all detections to see earlier ones."
                  : "No assessment has identified a technology on this asset yet."
              }
            />
          ) : (
            <DataTable
              columns={componentColumns}
              rows={componentSort.sortedRows}
              rowKey={(row) => row.id}
              caption="Technologies detected on the asset"
              sort={componentSort.sort}
              onSort={componentSort.toggleSort}
              sortNote={PAGE_SORT_NOTE}
            />
          )}
          {componentPage && componentPage.total > 0 ? (
            <Pagination
              offset={offsetOf("technologies")}
              limit={PAGE_SIZE}
              total={componentPage.total}
              count={componentPage.items.length}
              onOffsetChange={(next) => setOffsetOf("technologies", next)}
            />
          ) : null}
        </Card>
      </TabPanel>

      <TabPanel baseId="asset" id="ownership" active={tab === "ownership"}>
        <Card>
          <CardHeader
            title="Ownership"
            description="Every ownership challenge issued for this asset, newest first."
            action={
              needsVerification && canVerify ? (
                <Button variant="secondary" size="sm" icon={<ShieldCheck className="h-4 w-4" />} onClick={() => setVerifying(true)}>
                  Verify ownership
                </Button>
              ) : undefined
            }
          />
          {verifications.status === "error" ? (
            <ErrorState title="The ownership history could not be loaded" error={verifications.error} onRetry={verifications.reload} />
          ) : verifications.status === "loading" ? (
            <DataTable
              columns={verificationColumns}
              rows={[]}
              rowKey={(row) => row.id}
              caption="Ownership challenges of the asset"
              loading
            />
          ) : verificationPage && verificationPage.total === 0 ? (
            <EmptyState
              title="No ownership challenges yet"
              description="Verification history appears here once a challenge is issued."
            />
          ) : (
            <DataTable
              columns={verificationColumns}
              rows={verificationSort.sortedRows}
              rowKey={(row) => row.id}
              caption="Ownership challenges of the asset"
              sort={verificationSort.sort}
              onSort={verificationSort.toggleSort}
              sortNote={PAGE_SORT_NOTE}
            />
          )}
          {verificationPage && verificationPage.total > 0 ? (
            <Pagination
              offset={offsetOf("ownership")}
              limit={PAGE_SIZE}
              total={verificationPage.total}
              count={verificationPage.items.length}
              onOffsetChange={(next) => setOffsetOf("ownership", next)}
            />
          ) : null}
        </Card>
      </TabPanel>

      {/* Mounted only while open, so each dialog starts with a clean state. */}
      {verifying ? (
        <VerifyAssetDialog
          asset={data}
          onClose={() => setVerifying(false)}
          onVerified={() => {
            void asset.reload();
            void verifications.reload();
          }}
        />
      ) : null}
      {editing ? (
        <EditAssetDialog asset={data} onClose={() => setEditing(false)} onSaved={() => void asset.reload()} />
      ) : null}
      {deleting ? (
        <DeleteAssetDialog asset={data} onClose={() => setDeleting(false)} onDeleted={() => router.push("/assets")} />
      ) : null}
      {startOpen ? (
        <StartScanDialog
          onClose={() => setStartOpen(false)}
          initialAssetId={data.id}
          onStarted={(scan) => router.push(`/website-scans/${scan.id}`)}
        />
      ) : null}
    </>
  );
}
