"use client";

import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import { Bell } from "lucide-react";
import { useToast } from "@/components/providers/toast-provider";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { EmptyState, ErrorState } from "@/components/ui/states";
import { useAsync } from "@/hooks/use-async";
import { usePoll } from "@/hooks/use-poll";
import { ApiError } from "@/lib/api/client";
import { notificationsApi } from "@/lib/api/notifications";
import type { NotificationOut, NotificationPage } from "@/lib/api/types";
import { cn } from "@/lib/cn";
import { formatDateTime } from "@/lib/format";
import { notificationHref } from "@/lib/notifications";

/** How often the bell reads the feed. The API does not count that read as activity of the user. */
export const NOTIFICATION_POLL_MS = 60_000;
const PAGE_SIZE = 10;
/** The most the API returns in one page, and so the most the panel lists. */
const MAX_ITEMS = 100;

function Item({ notification, onOpen }: { notification: NotificationOut; onOpen: () => void }) {
  const href = notificationHref(notification);
  const unread = notification.read_at === null;
  const className =
    "flex w-full items-start gap-3 px-4 py-3 text-left transition-colors hover:bg-navy-700/50 focus-visible:bg-navy-700/50 focus-visible:outline-none";
  const content = (
    <>
      <span
        className={cn("mt-1.5 h-2 w-2 shrink-0 rounded-full", unread ? "bg-accent" : "bg-transparent")}
        aria-hidden
      />
      <span className="min-w-0 flex-1">
        <span className={cn("block text-sm", unread ? "font-medium text-ink" : "text-ink-muted")}>
          {unread ? <span className="sr-only">Unread: </span> : null}
          {notification.title}
        </span>
        {notification.body ? (
          <span className="mt-0.5 block break-words text-xs text-ink-muted">{notification.body}</span>
        ) : null}
        <span className="mt-1 block text-[11px] text-ink-faint">{formatDateTime(notification.created_at)}</span>
      </span>
    </>
  );
  return href ? (
    <Link href={href} onClick={onOpen} className={className}>
      {content}
    </Link>
  ) : (
    <button type="button" onClick={onOpen} className={className}>
      {content}
    </button>
  );
}

export function NotificationBell() {
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [limit, setLimit] = useState(PAGE_SIZE);
  const [busy, setBusy] = useState(false);
  const rootRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);

  // `limit` is not a dependency: a longer list replaces the shorter one when it arrives.
  const feed = useAsync<NotificationPage>((signal) => notificationsApi.list({ limit }, signal), [], true, {
    keepPreviousData: true,
  });
  usePoll(feed, true, NOTIFICATION_POLL_MS);

  useEffect(() => {
    if (!open) return;
    const onPointerDown = (event: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(event.target as Node)) setOpen(false);
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      setOpen(false);
      triggerRef.current?.focus();
    };
    document.addEventListener("mousedown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("mousedown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [open]);

  const page = feed.data;
  const unread = page?.unread_count ?? 0;

  const change = async (request: () => Promise<unknown>) => {
    try {
      await request();
      await feed.reload();
    } catch (cause) {
      toast.push({
        tone: "error",
        title: "The notifications could not be updated",
        description: cause instanceof ApiError ? cause.message : undefined,
      });
    }
  };

  const openItem = (notification: NotificationOut) => {
    if (notificationHref(notification)) setOpen(false);
    if (notification.read_at === null) void change(() => notificationsApi.read(notification.id));
  };

  const readAll = async () => {
    setBusy(true);
    await change(() => notificationsApi.readAll());
    setBusy(false);
  };

  return (
    <div className="relative" ref={rootRef}>
      <button
        ref={triggerRef}
        type="button"
        onClick={() => {
          if (!open) void feed.reload();
          setOpen(!open);
        }}
        aria-haspopup="dialog"
        aria-expanded={open}
        aria-label={unread > 0 ? `Notifications, ${unread} unread` : "Notifications"}
        className="relative rounded-lg p-2 text-ink-muted transition-colors hover:bg-navy-700/60 hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/60"
      >
        <Bell className="h-5 w-5" aria-hidden />
        {unread > 0 ? (
          <span
            className="absolute -right-0.5 -top-0.5 flex h-4 min-w-4 items-center justify-center rounded-full bg-accent px-1 text-[10px] font-semibold text-white"
            aria-hidden
          >
            {unread > 99 ? "99+" : unread}
          </span>
        ) : null}
      </button>

      {open ? (
        <div
          role="dialog"
          aria-label="Notifications"
          className="fixed inset-x-4 top-16 mt-1 animate-scale-in overflow-hidden rounded-xl border border-line bg-navy-800 shadow-2xl sm:absolute sm:inset-x-auto sm:right-0 sm:top-full sm:mt-2 sm:w-96"
        >
          <div className="flex items-center justify-between gap-3 border-b border-line px-4 py-3">
            <h2 className="text-sm font-semibold text-ink">Notifications</h2>
            <Button variant="ghost" size="sm" onClick={readAll} loading={busy} disabled={unread === 0}>
              Mark all as read
            </Button>
          </div>
          <div className="max-h-96 overflow-y-auto">
            {feed.status === "error" ? (
              <ErrorState title="The notifications could not be loaded" error={feed.error} onRetry={feed.reload} />
            ) : !page ? (
              <div className="space-y-3 p-4" aria-busy="true" aria-label="Loading notifications">
                <Skeleton className="h-12 w-full" />
                <Skeleton className="h-12 w-full" />
              </div>
            ) : page.items.length === 0 ? (
              <EmptyState
                icon={<Bell className="h-5 w-5" />}
                title="No notifications"
                description="Finished assessments, verified assets and reports appear here."
              />
            ) : (
              <ul className="divide-y divide-line">
                {page.items.map((notification) => (
                  <li key={notification.id}>
                    <Item notification={notification} onOpen={() => openItem(notification)} />
                  </li>
                ))}
              </ul>
            )}
          </div>
          {page && page.items.length < Math.min(page.total, MAX_ITEMS) ? (
            <div className="border-t border-line p-2 text-center">
              <Button
                variant="ghost"
                size="sm"
                loading={feed.refreshing}
                onClick={() => {
                  setLimit(Math.min(page.items.length + PAGE_SIZE, MAX_ITEMS));
                  void feed.reload();
                }}
              >
                Show older
              </Button>
            </div>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
