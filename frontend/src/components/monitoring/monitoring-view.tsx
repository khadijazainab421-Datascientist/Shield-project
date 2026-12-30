"use client";

import { useState } from "react";
import Link from "next/link";
import { Plus, RefreshCw } from "lucide-react";
import { RemoveScheduleDialog } from "@/components/monitoring/remove-schedule-dialog";
import { ScheduleDialog } from "@/components/monitoring/schedule-dialog";
import { useSession } from "@/components/providers/session-provider";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { DataTable } from "@/components/ui/data-table";
import { PageHeader } from "@/components/ui/page-header";
import { Pagination } from "@/components/ui/pagination";
import { AuthRequired, EmptyState, ErrorState } from "@/components/ui/states";
import { useMonitors } from "@/hooks/use-monitors";
import { offsetParam, readOffset, useUrlParams } from "@/hooks/use-url-params";
import type { MonitorOut } from "@/lib/api/types";
import { formatDateTime } from "@/lib/format";
import { describeChanges, monitorFrequencyLabels, monitorOutcomeNotes, scoreChange } from "@/lib/monitoring";
import type { DataTableColumn } from "@/lib/table";

const PAGE_SIZE = 20;
const linkClass = "transition-colors hover:text-accent-400";

function Score({ monitor }: { monitor: MonitorOut }) {
  const change = scoreChange(monitor);
  return (
    <span className="whitespace-nowrap tabular-nums text-ink">
      {monitor.latest?.posture_score ?? "—"}
      {change ? (
        <span className={change > 0 ? "ml-1.5 text-xs text-ok" : "ml-1.5 text-xs text-danger"}>
          {change > 0 ? `+${change}` : `−${Math.abs(change)}`}
        </span>
      ) : null}
    </span>
  );
}

const columns: readonly DataTableColumn<MonitorOut>[] = [
  {
    key: "asset",
    header: "Asset",
    render: (monitor) => (
      <div className="max-w-[12rem] sm:max-w-xs">
        <p className="truncate font-mono text-xs text-ink">
          <Link href={`/assets/${monitor.asset_id}`} title={monitor.hostname} className={linkClass}>
            {monitor.hostname}
          </Link>
        </p>
        {monitor.asset_verified ? null : (
          <Badge tone="warning" className="mt-1">
            Not verified
          </Badge>
        )}
      </div>
    ),
  },
  {
    key: "frequency",
    header: "Schedule",
    render: (monitor) => {
      const note = monitor.last_outcome ? monitorOutcomeNotes[monitor.last_outcome] : null;
      return (
        <div className="text-xs">
          <p className="whitespace-nowrap text-ink">{monitorFrequencyLabels[monitor.frequency]}</p>
          <p className="whitespace-nowrap text-ink-faint">Next: {formatDateTime(monitor.next_run_at)}</p>
          {note ? <p className="text-warn">{note}</p> : null}
        </div>
      );
    },
  },
  {
    key: "latest",
    header: "Latest assessment",
    render: (monitor) =>
      monitor.latest ? (
        <Link href={`/website-scans/${monitor.latest.scan_id}`} className={`whitespace-nowrap text-xs ${linkClass}`}>
          {formatDateTime(monitor.latest.finished_at)}
        </Link>
      ) : (
        <span className="text-xs text-ink-faint">Not assessed yet</span>
      ),
  },
  { key: "score", header: "Score", align: "right", render: (monitor) => <Score monitor={monitor} /> },
  {
    key: "changes",
    header: "Changes",
    render: (monitor) => <span className="text-xs text-ink-muted">{describeChanges(monitor.latest) ?? "—"}</span>,
  },
];

/**
 * `/monitoring`: the assets that are assessed on a schedule, and what changed
 * between the two latest assessments of each.
 */
export function MonitoringView() {
  const { status, can } = useSession();
  const signedIn = status === "authenticated";
  const canManage = can("monitor.manage");
  const { params, setParams } = useUrlParams();
  const offset = readOffset(params, PAGE_SIZE);
  const monitors = useMonitors(PAGE_SIZE, offset, signedIn);
  const page = monitors.data;
  // `null` in `editing` is a new schedule.
  const [editing, setEditing] = useState<{ monitor: MonitorOut | null } | null>(null);
  const [removing, setRemoving] = useState<MonitorOut | null>(null);

  const actions: DataTableColumn<MonitorOut> = {
    key: "actions",
    header: "Actions",
    align: "right",
    render: (monitor) => (
      <div className="flex justify-end gap-1">
        <Button
          variant="ghost"
          size="sm"
          aria-label={`Change the schedule of ${monitor.hostname}`}
          onClick={() => setEditing({ monitor })}
        >
          Change
        </Button>
        <Button
          variant="ghost"
          size="sm"
          aria-label={`Remove the schedule of ${monitor.hostname}`}
          onClick={() => setRemoving(monitor)}
        >
          Remove
        </Button>
      </div>
    ),
  };
  const newButton = (size: "sm" | "md") => (
    <Button size={size} icon={<Plus className="h-4 w-4" />} onClick={() => setEditing({ monitor: null })}>
      Schedule assessments
    </Button>
  );

  return (
    <>
      <PageHeader
        title="Monitoring"
        description="Verified assets that are assessed on a schedule. A scheduled assessment sends a notification only when its findings differ from the assessment before it, or when it fails."
        actions={
          signedIn ? (
            <>
              <Button
                variant="secondary"
                icon={<RefreshCw className="h-4 w-4" />}
                onClick={monitors.reload}
                loading={monitors.refreshing}
                disabled={monitors.status === "loading"}
              >
                Refresh
              </Button>
              {canManage ? newButton("md") : null}
            </>
          ) : undefined
        }
      />

      <Card>
        {!signedIn ? (
          <AuthRequired feature="Monitoring" />
        ) : monitors.status === "error" ? (
          <ErrorState title="The schedules could not be loaded" error={monitors.error} onRetry={monitors.reload} />
        ) : page && page.total === 0 ? (
          <EmptyState
            title="Nothing is scheduled"
            description="Schedule the assessments of a verified asset. What changes between them appears here."
            action={canManage ? newButton("sm") : undefined}
          />
        ) : (
          <DataTable
            columns={canManage ? [...columns, actions] : columns}
            rows={page?.items ?? []}
            rowKey={(monitor) => monitor.id}
            caption="Schedules"
            loading={!page}
          />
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

      {editing ? (
        <ScheduleDialog monitor={editing.monitor} onClose={() => setEditing(null)} onSaved={monitors.reload} />
      ) : null}
      {removing ? (
        <RemoveScheduleDialog monitor={removing} onClose={() => setRemoving(null)} onRemoved={monitors.reload} />
      ) : null}
    </>
  );
}
