"use client";

import { useState } from "react";
import { Laptop, RefreshCw } from "lucide-react";
import { useToast } from "@/components/providers/toast-provider";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { EmptyState, ErrorState } from "@/components/ui/states";
import { useAsync } from "@/hooks/use-async";
import { authApi } from "@/lib/api/auth";
import { ApiError } from "@/lib/api/client";
import type { SessionOut } from "@/lib/api/types";
import { formatDateTime } from "@/lib/format";

function describe(session: SessionOut): string {
  const agent = session.user_agent ?? "Unknown client";
  return agent.length > 90 ? `${agent.slice(0, 90)}…` : agent;
}

export function SessionsCard() {
  const toast = useToast();
  const sessions = useAsync((signal) => authApi.sessions(signal), []);
  const [revoking, setRevoking] = useState<string | null>(null);

  const revoke = async (session: SessionOut) => {
    setRevoking(session.id);
    try {
      await authApi.revokeSession(session.id);
      toast.push({ tone: "info", title: "Session revoked" });
      sessions.reload();
    } catch (cause) {
      toast.push({
        tone: "error",
        title: "The session was not revoked",
        description: cause instanceof ApiError ? cause.message : "An unexpected error occurred.",
      });
    } finally {
      setRevoking(null);
    }
  };

  return (
    <Card>
      <CardHeader
        title="Active sessions"
        description="Every browser signed in to your account."
        action={
          <Button
            variant="ghost"
            size="sm"
            onClick={sessions.reload}
            disabled={sessions.status === "loading"}
            aria-label="Refresh sessions"
          >
            <RefreshCw className="h-4 w-4" />
          </Button>
        }
      />
      <CardBody className="p-0">
        {sessions.status === "loading" ? (
          <div className="space-y-3 px-5 py-4">
            {[0, 1].map((row) => (
              <Skeleton key={row} className="h-12 w-full" />
            ))}
          </div>
        ) : sessions.status === "error" ? (
          <ErrorState title="The sessions could not be loaded" error={sessions.error} onRetry={sessions.reload} />
        ) : sessions.data && sessions.data.items.length > 0 ? (
          <ul className="divide-y divide-line">
            {sessions.data.items.map((session) => (
              <li
                key={session.id}
                className="flex flex-col gap-3 px-5 py-4 transition-colors hover:bg-navy-700/30 sm:flex-row sm:items-center"
              >
                <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-line bg-navy-700/50 text-ink-muted">
                  <Laptop className="h-4 w-4" />
                </span>
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <p className="truncate text-sm text-ink">{describe(session)}</p>
                    {session.current ? <Badge tone="accent">This browser</Badge> : null}
                  </div>
                  <p className="mt-0.5 text-xs text-ink-muted">
                    {session.ip_address ?? "Unknown address"} · last seen {formatDateTime(session.last_seen_at)} ·
                    expires {formatDateTime(session.expires_at)}
                  </p>
                </div>
                {!session.current ? (
                  <Button
                    variant="danger"
                    size="sm"
                    onClick={() => void revoke(session)}
                    loading={revoking === session.id}
                  >
                    Revoke
                  </Button>
                ) : null}
              </li>
            ))}
          </ul>
        ) : (
          <EmptyState title="No active sessions" description="Sign in again to start a session." />
        )}
      </CardBody>
    </Card>
  );
}
