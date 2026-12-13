"use client";

import { useState } from "react";
import Link from "next/link";
import { Plus, RefreshCw, Search } from "lucide-react";
import { AssetTable } from "@/components/assets/asset-table";
import { CreateAssetDialog } from "@/components/assets/create-asset-dialog";
import { DeleteAssetDialog } from "@/components/assets/delete-asset-dialog";
import { VerifyAssetDialog } from "@/components/assets/verify-asset-dialog";
import { useSession } from "@/components/providers/session-provider";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input, Select } from "@/components/ui/input";
import { PageHeader } from "@/components/ui/page-header";
import { AuthRequired, EmptyState, ErrorState } from "@/components/ui/states";
import { useAssets } from "@/hooks/use-assets";
import { useDebouncedValue } from "@/hooks/use-debounced-value";
import type { AssetOut, AssetType, VerificationStatus } from "@/lib/api/types";

const PAGE_SIZE = 20;

export default function AssetsPage() {
  const { status, can } = useSession();
  const signedIn = status === "authenticated";
  const canCreate = can("asset.create");
  const canVerify = can("asset.verify");
  const canDelete = can("asset.delete");

  const [search, setSearch] = useState("");
  const [type, setType] = useState<AssetType | "">("");
  const [verification, setVerification] = useState<VerificationStatus | "">("");
  const [offset, setOffset] = useState(0);
  const debouncedSearch = useDebouncedValue(search);

  const assets = useAssets(
    { search: debouncedSearch, type, status: verification, limit: PAGE_SIZE, offset },
    signedIn,
  );

  const [createOpen, setCreateOpen] = useState(false);
  const [verifying, setVerifying] = useState<AssetOut | null>(null);
  const [deleting, setDeleting] = useState<AssetOut | null>(null);

  const filtersActive = Boolean(debouncedSearch || type || verification);
  const page = assets.data;

  const clearFilters = () => {
    setSearch("");
    setType("");
    setVerification("");
    setOffset(0);
  };

  return (
    <>
      <PageHeader
        title="Assets"
        description="Hostnames your organization owns or is authorized to assess. Ownership is verified before an asset can be scanned."
        actions={
          <>
            <Button
              variant="secondary"
              icon={<RefreshCw className="h-4 w-4" />}
              onClick={assets.reload}
              disabled={!signedIn || assets.status === "loading"}
            >
              Refresh
            </Button>
            <Button
              icon={<Plus className="h-4 w-4" />}
              onClick={() => setCreateOpen(true)}
              disabled={!signedIn || !canCreate}
              title={canCreate ? undefined : "Your role cannot add assets"}
            >
              Add asset
            </Button>
          </>
        }
      />

      {!signedIn ? (
        <Card>
          <AuthRequired feature="Assets" />
        </Card>
      ) : (
        <>
          <div className="mb-4 flex flex-col gap-3 sm:flex-row">
            <div className="relative flex-1">
              <Search
                className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-ink-faint"
                aria-hidden
              />
              <Input
                value={search}
                onChange={(event) => {
                  setSearch(event.target.value);
                  setOffset(0);
                }}
                placeholder="Search by hostname or name"
                aria-label="Search assets"
                className="pl-9"
              />
            </div>
            <Select
              value={type}
              onChange={(event) => {
                setType(event.target.value as AssetType | "");
                setOffset(0);
              }}
              aria-label="Filter by type"
              className="sm:w-44"
            >
              <option value="">All types</option>
              <option value="website">Website</option>
              <option value="web_application">Web application</option>
            </Select>
            <Select
              value={verification}
              onChange={(event) => {
                setVerification(event.target.value as VerificationStatus | "");
                setOffset(0);
              }}
              aria-label="Filter by ownership status"
              className="sm:w-48"
            >
              <option value="">All statuses</option>
              <option value="verified">Verified</option>
              <option value="pending_verification">Pending</option>
              <option value="revoked">Revoked</option>
            </Select>
          </div>

          <Card>
            {assets.status === "error" ? (
              <ErrorState title="The assets could not be loaded" error={assets.error} onRetry={assets.reload} />
            ) : assets.status === "loading" ? (
              <AssetTable
                assets={[]}
                loading
                canVerify={false}
                canDelete={false}
                onVerify={() => undefined}
                onDelete={() => undefined}
              />
            ) : page && page.items.length === 0 ? (
              <EmptyState
                title={filtersActive ? "No assets match these filters" : "No assets yet"}
                description={
                  filtersActive
                    ? "Try a different search, or clear the filters."
                    : "Add the first hostname your organization owns. You will verify it before any scan can run."
                }
                action={
                  filtersActive ? (
                    <Button variant="secondary" size="sm" onClick={clearFilters}>
                      Clear filters
                    </Button>
                  ) : (
                    <div className="flex flex-col items-center gap-2">
                      <Button
                        size="sm"
                        icon={<Plus className="h-4 w-4" />}
                        onClick={() => setCreateOpen(true)}
                        disabled={!canCreate}
                      >
                        Add asset
                      </Button>
                      <Link href="/assets/new" className="text-xs text-ink-faint transition-colors hover:text-ink">
                        or open the form on its own page
                      </Link>
                    </div>
                  )
                }
              />
            ) : (
              <AssetTable
                assets={page?.items ?? []}
                loading={false}
                canVerify={canVerify}
                canDelete={canDelete}
                onVerify={setVerifying}
                onDelete={setDeleting}
              />
            )}

            {page && page.total > 0 ? (
              <div className="flex items-center justify-between border-t border-line px-5 py-3 text-xs text-ink-muted">
                <span>
                  Showing {page.offset + 1}–{page.offset + page.items.length} of {page.total}
                </span>
                <div className="flex gap-2">
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={offset === 0}
                    onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
                  >
                    Previous
                  </Button>
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={offset + PAGE_SIZE >= page.total}
                    onClick={() => setOffset(offset + PAGE_SIZE)}
                  >
                    Next
                  </Button>
                </div>
              </div>
            ) : null}
          </Card>
        </>
      )}

      <CreateAssetDialog open={createOpen} onClose={() => setCreateOpen(false)} onCreated={assets.reload} />
      {/* Keyed by asset so each dialog starts with a clean state. */}
      <VerifyAssetDialog
        key={`verify-${verifying?.id ?? "none"}`}
        asset={verifying}
        onClose={() => setVerifying(null)}
        onVerified={assets.reload}
      />
      <DeleteAssetDialog
        key={`delete-${deleting?.id ?? "none"}`}
        asset={deleting}
        onClose={() => setDeleting(null)}
        onDeleted={assets.reload}
      />
    </>
  );
}
