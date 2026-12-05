"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useSyncExternalStore, type ReactNode } from "react";
import { useSession } from "@/components/providers/session-provider";
import { SessionNotice } from "@/components/layout/session-notice";
import { isFramed, noopSubscribe } from "@/lib/frame";

interface AuthCardProps {
  title: string;
  description: string;
  children: ReactNode;
  footer?: ReactNode;
}

/** Sends an already signed-in visitor back to the console. */
export function AuthCard({ title, description, children, footer }: AuthCardProps) {
  const router = useRouter();
  const { status } = useSession();
  // False during the server render, so the first client render matches it.
  const framed = useSyncExternalStore(noopSubscribe, isFramed, () => false);

  useEffect(() => {
    if (status === "authenticated") router.replace("/");
  }, [status, router]);

  return (
    <div className="w-full max-w-md">
      <SessionNotice />
      <div className="rounded-xl border border-line bg-navy-800/90 p-6 shadow-2xl sm:p-8">
        <h1 className="text-xl font-semibold tracking-tight text-white">{title}</h1>
        <p className="mt-1 text-sm text-ink-muted">{description}</p>
        {framed ? (
          <p className="mt-4 rounded-lg border border-line bg-navy-900/60 px-3 py-2 text-xs leading-relaxed text-ink-muted">
            This page is embedded in another site. Browsers do not send the sign-in cookie to embedded
            pages, so sign-in will not persist here.{" "}
            <a
              href={window.location.href}
              target="_blank"
              rel="noreferrer"
              className="font-medium text-accent-400 underline underline-offset-2 transition-colors hover:text-accent"
            >
              Open it in a new tab
            </a>{" "}
            to use your account.
          </p>
        ) : null}
        <div className="mt-6">
          {status === "authenticated" ? <p className="text-sm text-ink-muted">Redirecting…</p> : children}
        </div>
      </div>
      {footer ? <p className="mt-5 text-center text-sm text-ink-muted">{footer}</p> : null}
      <p className="mt-3 text-center text-sm text-ink-muted">
        <Link href="/" className="text-ink-faint transition-colors hover:text-ink">
          Back to the console
        </Link>
      </p>
    </div>
  );
}
