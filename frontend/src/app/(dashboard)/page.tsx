"use client";

import Link from "next/link";
import { Activity, ArrowRight, Globe, ScanLine, ShieldAlert, ShieldCheck } from "lucide-react";
import { useHealth, type ServiceStatus } from "@/components/providers/health-provider";
import { useSession } from "@/components/providers/session-provider";
import { SoonBadge, VerificationBadge } from "@/components/ui/badge";
import { ButtonLink } from "@/components/ui/button-link";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { PageHeader } from "@/components/ui/page-header";
import { Skeleton } from "@/components/ui/skeleton";
import { StatCard } from "@/components/ui/stat-card";
import { EmptyState, ErrorState } from "@/components/ui/states";
import { useAssetSummary } from "@/hooks/use-assets";
import { cn } from "@/lib/cn";
import { assetTypeLabel, formatDate } from "@/lib/format";

/** What the assessment will look at. None of it has run. */
const PLANNED_CHECKS = [
  "HTTPS and redirects",
  "TLS certificates",
  "Security headers",
  "Cookies",
  "DNS records",
  "Site content",
];

const SERVICE_VALUE: Record<ServiceStatus, string> = {
  loading: "Checking",
  operational: "Operational",
  degraded: "Degraded",
  unavailable: "Unreachable",
};

function OwnershipBar({ verified, pending, revoked }: { verified: number; pending: number; revoked: number }) {
  const total = verified + pending + revoked;
  const segments = [
    { label: "Verified", value: verified, color: "bg-ok" },
    { label: "Pending", value: pending, color: "bg-warn" },
    { label: "Revoked", value: revoked, color: "bg-danger" },
  ];
  return (
    <div>
      <div className="flex h-2.5 w-full overflow-hidden rounded-full bg-navy-700">
        {segments.map((segment) =>
          segment.value > 0 ? (
            <div
              key={segment.label}
              className={cn(segment.color, "transition-all duration-500")}
              style={{ width: `${(segment.value / total) * 100}%` }}
            />
          ) : null,
        )}
      </div>
      <dl className="mt-4 space-y-2">
        {segments.map((segment) => (
          <div key={segment.label} className="flex items-center justify-between text-xs">
            <dt className="flex items-center gap-2 text-ink-muted">
              <span className={cn("h-2 w-2 rounded-full", segment.color)} />
              {segment.label}
            </dt>
            <dd className="font-mono text-ink">{segment.value}</dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

export default function OverviewPage() {
  const { status, me } = useSession();
  const health = useHealth();
  const signedIn = status === "authenticated";
  const summary = useAssetSummary(signedIn);

  const count = (key: "total" | "verified"): string => {
    if (summary.status === "success" && summary.data) return String(summary.data[key]);
    if (summary.status === "error") return "—";
    return "…";
  };

  return (
    <>
      <PageHeader
        title="Overview"
        description={
          me
            ? `${me.organization.name} · signed in as ${me.user.email}`
            : "Sign in to see your organization's assets."
        }
        actions={
          <ButtonLink href="/assets" variant="secondary">
            View assets
          </ButtonLink>
        }
      />

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard
          label="Service"
          value={SERVICE_VALUE[health.status]}
          hint={
            health.checks
              ? `Database ${health.checks.database} · Redis ${health.checks.redis}`
              : "Readiness probe"
          }
          icon={<Activity className="h-4 w-4" />}
          loading={health.status === "loading"}
        />
        <StatCard
          label="Assets"
          value={signedIn ? count("total") : "—"}
          hint={signedIn ? "In your organization" : "Sign in to view"}
          icon={<Globe className="h-4 w-4" />}
          loading={signedIn && summary.status === "loading"}
        />
        <StatCard
          label="Verified"
          value={signedIn ? count("verified") : "—"}
          hint="Ownership confirmed"
          icon={<ShieldCheck className="h-4 w-4" />}
          loading={signedIn && summary.status === "loading"}
        />
        <StatCard
          label="Scan coverage"
          value="Not available"
          hint="No scan data available"
          icon={<ScanLine className="h-4 w-4" />}
        />
      </div>

      <div className="mt-6 grid gap-6 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader
            title="Security posture"
            description="Findings from configuration assessments."
            action={<SoonBadge />}
          />
          <CardBody>
            <EmptyState
              icon={<ShieldAlert className="h-5 w-5" />}
              title="No scan data available"
              description="No assessment has run for this organization, and scans are not available in this build. There are no findings to show."
              action={
                <ButtonLink href="/website-scans" variant="secondary" size="sm">
                  See what is planned
                </ButtonLink>
              }
            />
          </CardBody>
        </Card>

        <Card>
          <CardHeader title="Assets by ownership" description="From the asset register." />
          <CardBody>
            {!signedIn ? (
              <EmptyState title="Sign in to view" description="The asset register belongs to your organization." />
            ) : summary.status === "loading" ? (
              <div className="space-y-3">
                <Skeleton className="h-2.5 w-full rounded-full" />
                <Skeleton className="h-3 w-40" />
                <Skeleton className="h-3 w-32" />
              </div>
            ) : summary.status === "error" ? (
              <ErrorState title="Could not load assets" error={summary.error} onRetry={summary.reload} />
            ) : summary.data && summary.data.total > 0 ? (
              <OwnershipBar
                verified={summary.data.verified}
                pending={summary.data.pending}
                revoked={summary.data.revoked}
              />
            ) : (
              <EmptyState title="No assets yet" description="Add a hostname your organization owns." />
            )}
          </CardBody>
        </Card>
      </div>

      <div className="mt-6 grid gap-6 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader
            title="Recent assets"
            description="The latest additions to the asset register."
            action={
              <Link
                href="/assets"
                className="inline-flex items-center gap-1 text-xs text-accent-400 transition-colors hover:text-accent"
              >
                All assets
                <ArrowRight className="h-3.5 w-3.5" />
              </Link>
            }
          />
          <CardBody className="p-0">
            {!signedIn ? (
              <EmptyState title="Sign in to view" description="The asset register belongs to your organization." />
            ) : summary.status === "loading" ? (
              <div className="space-y-3 px-5 py-4">
                {[0, 1, 2].map((row) => (
                  <Skeleton key={row} className="h-10 w-full" />
                ))}
              </div>
            ) : summary.status === "error" ? (
              <ErrorState title="Could not load assets" error={summary.error} onRetry={summary.reload} />
            ) : summary.data && summary.data.recent.length > 0 ? (
              <ul className="divide-y divide-line">
                {summary.data.recent.map((asset) => (
                  <li
                    key={asset.id}
                    className="flex items-center gap-4 px-5 py-3.5 transition-colors hover:bg-navy-700/30"
                  >
                    <div className="min-w-0 flex-1">
                      <p className="truncate text-sm font-medium text-ink">{asset.name}</p>
                      <p className="truncate font-mono text-xs text-ink-muted">
                        {asset.scheme}://{asset.hostname} · {assetTypeLabel(asset.type)}
                      </p>
                    </div>
                    <span className="hidden text-xs text-ink-faint sm:block">
                      {formatDate(asset.created_at)}
                    </span>
                    <VerificationBadge status={asset.verification_status} />
                  </li>
                ))}
              </ul>
            ) : (
              <EmptyState
                title="No assets yet"
                description="Add the first hostname your organization owns."
                action={
                  <ButtonLink href="/assets" size="sm">
                    Add an asset
                  </ButtonLink>
                }
              />
            )}
          </CardBody>
        </Card>

        <Card>
          <CardHeader title="Planned checks" description="None of these have run." />
          <CardBody>
            <ul className="space-y-2">
              {PLANNED_CHECKS.map((check) => (
                <li
                  key={check}
                  className="flex items-center justify-between rounded-lg border border-line bg-navy-900/50 px-3 py-2 text-xs text-ink-muted"
                >
                  {check}
                  <span className="text-[11px] text-ink-faint">Not assessed</span>
                </li>
              ))}
            </ul>
          </CardBody>
        </Card>
      </div>
    </>
  );
}
