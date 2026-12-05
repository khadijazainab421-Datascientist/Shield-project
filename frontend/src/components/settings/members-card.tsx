"use client";

import { Users } from "lucide-react";
import { useSession } from "@/components/providers/session-provider";
import { RoleBadge } from "@/components/ui/badge";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { EmptyState, ErrorState } from "@/components/ui/states";
import { useAsync } from "@/hooks/use-async";
import { organizationsApi } from "@/lib/api/organizations";
import { formatDate } from "@/lib/format";

export function MembersCard() {
  const { me } = useSession();
  const members = useAsync((signal) => organizationsApi.members({ limit: 100 }, signal), []);

  return (
    <Card>
      <CardHeader title="Members" description="People with access to this organization." />
      <CardBody className="p-0">
        {members.status === "loading" ? (
          <div className="space-y-3 px-5 py-4">
            {[0, 1].map((row) => (
              <Skeleton key={row} className="h-10 w-full" />
            ))}
          </div>
        ) : members.status === "error" ? (
          <ErrorState title="The members could not be loaded" error={members.error} onRetry={members.reload} />
        ) : members.data && members.data.items.length > 0 ? (
          <ul className="divide-y divide-line">
            {members.data.items.map((member) => (
              <li
                key={member.user_id}
                className="flex items-center gap-3 px-5 py-3.5 transition-colors hover:bg-navy-700/30"
              >
                <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full border border-line bg-navy-700/50 text-ink-muted">
                  <Users className="h-4 w-4" />
                </span>
                <div className="min-w-0 flex-1">
                  <p className="truncate text-sm text-ink">
                    {member.full_name ?? member.email}
                    {member.user_id === me?.user.id ? (
                      <span className="ml-2 text-xs text-ink-faint">(you)</span>
                    ) : null}
                  </p>
                  <p className="truncate text-xs text-ink-muted">
                    {member.email} · joined {formatDate(member.joined_at)}
                  </p>
                </div>
                <RoleBadge role={member.role} />
              </li>
            ))}
          </ul>
        ) : (
          <EmptyState title="No members" description="The organization has no members yet." />
        )}
      </CardBody>
    </Card>
  );
}
