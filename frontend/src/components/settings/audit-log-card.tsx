"use client";

import { useMemo, useState } from "react";
import { ScrollText } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { DataTable } from "@/components/ui/data-table";
import { Field, Input, Select } from "@/components/ui/input";
import { Pagination } from "@/components/ui/pagination";
import { EmptyState, ErrorState } from "@/components/ui/states";
import { useAsync } from "@/hooks/use-async";
import { useMemberIndex } from "@/hooks/use-members";
import { auditApi } from "@/lib/api/audit";
import type { AuditLogOut, MemberOut } from "@/lib/api/types";
import { auditActionLabel, auditActionLabels, dayStart } from "@/lib/audit";
import { evidenceLines } from "@/lib/evidence";
import { formatDateTime, shortId, titleCase } from "@/lib/format";
import type { DataTableColumn } from "@/lib/table";

const PAGE_SIZE = 25;
const NO_FILTERS = { action: "", actor: "", from: "", to: "" };

const ACTIONS = Object.entries(auditActionLabels).sort(([, a], [, b]) => a.localeCompare(b));

function actorName(entry: AuditLogOut, members: Map<string, MemberOut>): string {
  if (!entry.actor_user_id) return "System";
  const member = members.get(entry.actor_user_id);
  // Someone who has left the organization is known by the stored identifier only.
  return member ? (member.full_name ?? member.email) : `User ${shortId(entry.actor_user_id)}`;
}

function columns(members: Map<string, MemberOut>): DataTableColumn<AuditLogOut>[] {
  return [
    {
      key: "action",
      header: "Action",
      render: (entry) => (
        <div className="min-w-40">
          <p className="text-sm text-ink">{auditActionLabel(entry.action)}</p>
          <p className="font-mono text-[11px] text-ink-faint">{entry.action}</p>
        </div>
      ),
    },
    {
      key: "time",
      header: "Time",
      className: "whitespace-nowrap text-xs text-ink-muted",
      render: (entry) => <time dateTime={entry.created_at}>{formatDateTime(entry.created_at)}</time>,
    },
    {
      key: "actor",
      header: "By",
      className: "text-xs",
      render: (entry) => (
        <>
          <p className="text-ink">{actorName(entry, members)}</p>
          {entry.actor_role ? <p className="text-ink-faint">{titleCase(entry.actor_role)}</p> : null}
        </>
      ),
    },
    {
      key: "origin",
      header: "From",
      className: "text-xs text-ink-muted",
      render: (entry) => (
        <>
          <p className="font-mono">{entry.ip_address ?? "—"}</p>
          <p className="text-ink-faint">{entry.source}</p>
        </>
      ),
    },
    {
      key: "details",
      header: "Details",
      render: (entry) => {
        const lines = [
          ...(entry.resource_type ? [`${entry.resource_type}: ${entry.resource_id ?? "—"}`] : []),
          ...(Object.keys(entry.metadata).length > 0 ? evidenceLines(entry.metadata) : []),
          ...(entry.user_agent ? [`user_agent: ${entry.user_agent}`] : []),
        ];
        if (lines.length === 0) return <span className="text-xs text-ink-faint">—</span>;
        return (
          <details className="text-xs text-ink-muted">
            <summary className="cursor-pointer transition-colors hover:text-ink">Show</summary>
            <pre className="mt-2 max-w-md whitespace-pre-wrap break-all font-mono text-[11px]">{lines.join("\n")}</pre>
          </details>
        );
      },
    },
  ];
}

/** Settings → Audit log. Read-only, like the API behind it. */
export function AuditLogCard() {
  const [filters, setFilters] = useState(NO_FILTERS);
  const [offset, setOffset] = useState(0);
  const members = useMemberIndex(true);
  const query = {
    action: filters.action,
    actor_user_id: filters.actor,
    created_from: dayStart(filters.from),
    created_to: dayStart(filters.to, 1),
    limit: PAGE_SIZE,
    offset,
  };
  const log = useAsync((signal) => auditApi.list(query, signal), [query]);
  const tableColumns = useMemo(() => columns(members.index), [members.index]);

  const change = (next: Partial<typeof NO_FILTERS>) => {
    setFilters((current) => ({ ...current, ...next }));
    setOffset(0);
  };
  const filtered = Object.values(filters).some(Boolean);

  return (
    <Card>
      <CardHeader
        title="Audit log"
        description="What was done in this organization, by whom, and when. Entries cannot be changed or removed here."
        action={
          filtered ? (
            <Button variant="ghost" size="sm" onClick={() => change(NO_FILTERS)}>
              Clear filters
            </Button>
          ) : undefined
        }
      />
      <CardBody className="grid gap-3 border-b border-line sm:grid-cols-2 xl:grid-cols-4">
        <Field label="Action" htmlFor="audit-action">
          <Select id="audit-action" value={filters.action} onChange={(event) => change({ action: event.target.value })}>
            <option value="">All actions</option>
            {ACTIONS.map(([value, label]) => (
              <option key={value} value={value}>
                {label}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="Member" htmlFor="audit-actor">
          <Select id="audit-actor" value={filters.actor} onChange={(event) => change({ actor: event.target.value })}>
            <option value="">Everyone</option>
            {[...members.index.values()].map((member) => (
              <option key={member.user_id} value={member.user_id}>
                {member.full_name ?? member.email}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="From" htmlFor="audit-from">
          <Input
            id="audit-from"
            type="date"
            value={filters.from}
            max={filters.to || undefined}
            onChange={(event) => change({ from: event.target.value })}
          />
        </Field>
        <Field label="To" htmlFor="audit-to">
          <Input
            id="audit-to"
            type="date"
            value={filters.to}
            min={filters.from || undefined}
            onChange={(event) => change({ to: event.target.value })}
          />
        </Field>
      </CardBody>
      {log.status === "error" ? (
        <ErrorState title="The audit log could not be loaded" error={log.error} onRetry={log.reload} />
      ) : log.data && log.data.items.length === 0 ? (
        <EmptyState
          icon={<ScrollText className="h-5 w-5" />}
          title={filtered ? "No matching entries" : "No entries"}
          description={filtered ? "Change or clear the filters to see other entries." : undefined}
        />
      ) : (
        <>
          <DataTable
            caption="Audit log"
            columns={tableColumns}
            rows={log.data?.items ?? []}
            rowKey={(entry) => entry.id}
            loading={!log.data}
          />
          {log.data ? (
            <Pagination
              offset={offset}
              limit={PAGE_SIZE}
              total={log.data.total}
              count={log.data.items.length}
              onOffsetChange={setOffset}
            />
          ) : null}
        </>
      )}
    </Card>
  );
}
