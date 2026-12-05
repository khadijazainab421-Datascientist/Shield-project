import type { ReactNode } from "react";
import { CircleAlert, Inbox, Lock, Sparkles } from "lucide-react";
import { ApiError } from "@/lib/api/client";
import { cn } from "@/lib/cn";
import { SoonBadge } from "./badge";
import { Button } from "./button";
import { ButtonLink } from "./button-link";

interface EmptyStateProps {
  icon?: ReactNode;
  title: string;
  description?: string;
  action?: ReactNode;
  className?: string;
}

export function EmptyState({ icon, title, description, action, className }: EmptyStateProps) {
  return (
    <div className={cn("flex flex-col items-center justify-center px-6 py-12 text-center", className)}>
      <div className="flex h-12 w-12 items-center justify-center rounded-full border border-line bg-navy-700/50 text-ink-faint">
        {icon ?? <Inbox className="h-5 w-5" />}
      </div>
      <h3 className="mt-4 text-sm font-semibold text-ink">{title}</h3>
      {description ? (
        <p className="mt-1.5 max-w-sm text-xs leading-relaxed text-ink-muted">{description}</p>
      ) : null}
      {action ? <div className="mt-5">{action}</div> : null}
    </div>
  );
}

export function ErrorState({
  title = "Something went wrong",
  error,
  onRetry,
}: {
  title?: string;
  error: unknown;
  onRetry?: () => void;
}) {
  const message = error instanceof ApiError ? error.message : "An unexpected error occurred.";
  return (
    <div className="flex flex-col items-center justify-center px-6 py-12 text-center" role="alert">
      <div className="flex h-12 w-12 items-center justify-center rounded-full border border-danger/30 bg-danger/10 text-danger">
        <CircleAlert className="h-5 w-5" />
      </div>
      <h3 className="mt-4 text-sm font-semibold text-ink">{title}</h3>
      <p className="mt-1.5 max-w-sm text-xs leading-relaxed text-ink-muted">{message}</p>
      {onRetry ? (
        <Button variant="secondary" size="sm" className="mt-5" onClick={onRetry}>
          Try again
        </Button>
      ) : null}
    </div>
  );
}

export function AuthRequired({ feature }: { feature: string }) {
  return (
    <EmptyState
      icon={<Lock className="h-5 w-5" />}
      title="Sign in to continue"
      description={`${feature} belong to your organization. Sign in to see them.`}
      action={<ButtonLink href="/login">Sign in</ButtonLink>}
    />
  );
}

/** For an area whose API does not exist yet: says so, and shows no data. */
export function ComingSoon({
  title,
  description,
  planned,
}: {
  title: string;
  description: string;
  planned?: string[];
}) {
  return (
    <div className="rounded-xl border border-line bg-navy-800/85 px-6 py-12">
      <div className="mx-auto max-w-xl text-center">
        <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-full border border-accent/30 bg-accent/10 text-accent">
          <Sparkles className="h-5 w-5" />
        </div>
        <div className="mt-4 flex flex-wrap items-center justify-center gap-2">
          <h2 className="text-lg font-semibold text-white">{title}</h2>
          <SoonBadge />
        </div>
        <p className="mt-2 text-sm leading-relaxed text-ink-muted">{description}</p>
        {planned && planned.length > 0 ? (
          <ul className="mx-auto mt-6 grid max-w-lg gap-2 text-left sm:grid-cols-2">
            {planned.map((item) => (
              <li
                key={item}
                className="flex items-start gap-2 rounded-lg border border-line bg-navy-900/50 px-3 py-2 text-xs text-ink-muted"
              >
                <span className="mt-1 h-1.5 w-1.5 shrink-0 rounded-full bg-accent" />
                {item}
              </li>
            ))}
          </ul>
        ) : null}
        <p className="mt-6 text-xs text-ink-faint">
          Nothing here has been measured. This page fills in only when the API provides the data.
        </p>
      </div>
    </div>
  );
}
