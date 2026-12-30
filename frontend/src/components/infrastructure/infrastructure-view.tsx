"use client";

import { RefreshCw } from "lucide-react";
import { HostCard } from "@/components/infrastructure/host-card";
import { useSession } from "@/components/providers/session-provider";
import { Button } from "@/components/ui/button";
import { ButtonLink } from "@/components/ui/button-link";
import { Card } from "@/components/ui/card";
import { PageHeader } from "@/components/ui/page-header";
import { PageSkeleton } from "@/components/ui/page-skeleton";
import { Pagination } from "@/components/ui/pagination";
import { AuthRequired, EmptyState, ErrorState } from "@/components/ui/states";
import { useInfrastructure } from "@/hooks/use-infrastructure";
import { offsetParam, readOffset, useUrlParams } from "@/hooks/use-url-params";

const PAGE_SIZE = 10;

/** `/infrastructure`: the servers behind the assets. Reading it contacts none of them. */
export function InfrastructureView() {
  const { status, can } = useSession();
  const signedIn = status === "authenticated";
  const { params, setParams } = useUrlParams();
  const offset = readOffset(params, PAGE_SIZE);
  const hosts = useInfrastructure(PAGE_SIZE, offset, signedIn);
  const page = hosts.data;

  return (
    <>
      <PageHeader
        title="Infrastructure"
        description="The servers behind your assets, as their latest assessments saw them."
        actions={
          signedIn ? (
            <Button
              variant="secondary"
              icon={<RefreshCw className="h-4 w-4" />}
              onClick={hosts.reload}
              loading={hosts.refreshing}
              disabled={hosts.status === "loading"}
            >
              Refresh
            </Button>
          ) : undefined
        }
      />
      {!signedIn ? (
        <Card>
          <AuthRequired feature="Infrastructure" />
        </Card>
      ) : hosts.status === "error" ? (
        <Card>
          <ErrorState title="The servers could not be loaded" error={hosts.error} onRetry={hosts.reload} />
        </Card>
      ) : !page ? (
        <PageSkeleton label="Loading the servers" />
      ) : page.total === 0 ? (
        <Card>
          <EmptyState
            title="No assets yet"
            description="Add an asset and assess it. What the assessment sees of its server appears here."
            action={
              can("asset.create") ? (
                <ButtonLink href="/assets/new" size="sm">
                  Add asset
                </ButtonLink>
              ) : undefined
            }
          />
        </Card>
      ) : (
        <>
          <p className="mb-4 text-xs leading-relaxed text-ink-muted">
            Only ports 80 and 443 are checked. Proving that you own a hostname does not prove that you own the server,
            which a hosting service often shares between customers, so no other port is contacted. A hosting service or
            CDN can change addresses by itself.
          </p>
          <div className="space-y-4">
            {page.items.map((host) => (
              <HostCard key={host.asset_id} host={host} />
            ))}
          </div>
          {page.total > PAGE_SIZE ? (
            <Card className="mt-4">
              <Pagination
                offset={offset}
                limit={PAGE_SIZE}
                total={page.total}
                count={page.items.length}
                onOffsetChange={(next) => setParams({ offset: offsetParam(next) })}
              />
            </Card>
          ) : null}
        </>
      )}
    </>
  );
}
