"use client";

import Link from "next/link";
import { useState, type FormEvent } from "react";
import { useSession } from "@/components/providers/session-provider";
import { Button } from "@/components/ui/button";
import { ButtonLink } from "@/components/ui/button-link";
import { Field, Input } from "@/components/ui/input";
import { authApi } from "@/lib/api/auth";
import { ApiError } from "@/lib/api/client";

/**
 * Confirms an email address with the single-use token from the verification
 * email. The token is sent only when the visitor presses the button, so that
 * opening the link (by a mail scanner, a preview, or a second look) does not
 * use it up.
 */
export function VerifyEmailForm({ token }: { token: string }) {
  const { status, refresh } = useSession();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState(false);

  const [email, setEmail] = useState("");
  const [resending, setResending] = useState(false);
  const [resent, setResent] = useState(false);
  const [resendError, setResendError] = useState<string | null>(null);

  const verify = async () => {
    setBusy(true);
    setError(null);
    try {
      await authApi.verifyEmail(token);
      setDone(true);
      // A signed-in visitor sees the verified state without signing in again.
      if (status === "authenticated") refresh();
    } catch (cause) {
      setError(cause instanceof ApiError ? cause.message : "An unexpected error occurred.");
    } finally {
      setBusy(false);
    }
  };

  const resend = async (event: FormEvent) => {
    event.preventDefault();
    setResending(true);
    setResendError(null);
    try {
      await authApi.resendVerification(email.trim());
      setResent(true);
    } catch (cause) {
      setResendError(cause instanceof ApiError ? cause.message : "An unexpected error occurred.");
    } finally {
      setResending(false);
    }
  };

  if (done) {
    return (
      <div className="space-y-4">
        <p className="text-sm text-ink">Your email address has been verified.</p>
        <ButtonLink href={status === "authenticated" ? "/" : "/login"} className="w-full">
          {status === "authenticated" ? "Open the console" : "Sign in"}
        </ButtonLink>
      </div>
    );
  }

  // The way back while the address is not confirmed yet. A signed-in member
  // has no use for the sign-in page, and once the address is confirmed the
  // button above is the only next step, so the link is not shown then.
  const backLink =
    status === "authenticated" ? (
      <Link href="/" className="text-ink-faint transition-colors hover:text-ink">
        Back to the console
      </Link>
    ) : status === "anonymous" || status === "error" ? (
      <Link href="/login" className="text-accent-400 transition-colors hover:text-accent">
        Back to sign in
      </Link>
    ) : null;
  const footer = backLink ? (
    <p className="mt-5 border-t border-line pt-4 text-center text-sm text-ink-muted">{backLink}</p>
  ) : null;

  const resendForm = (
    <form onSubmit={resend} className="space-y-3 border-t border-line pt-4">
      <Field label="Send a new verification email" htmlFor="verify-email-address">
        <Input
          id="verify-email-address"
          type="email"
          value={email}
          onChange={(event) => setEmail(event.target.value)}
          autoComplete="email"
          required
        />
      </Field>
      {resendError ? (
        <p className="text-xs text-danger" role="alert">
          {resendError}
        </p>
      ) : null}
      {resent ? (
        <p className="text-xs leading-relaxed text-ink-muted">
          If the address belongs to an account that still needs verification, a new email is on its way.
        </p>
      ) : null}
      <Button type="submit" variant="secondary" className="w-full" loading={resending} disabled={resent}>
        Send the email
      </Button>
    </form>
  );

  if (!token) {
    return (
      <div className="space-y-4">
        <p className="text-sm text-ink-muted">
          Open the link from your verification email. It carries the token that confirms your address.
        </p>
        {resendForm}
        {footer}
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <p className="text-sm text-ink-muted">
        Press the button to confirm your email address. The link can be used once.
      </p>
      {error ? (
        <p className="text-xs text-danger" role="alert">
          {error}
        </p>
      ) : null}
      <Button className="w-full" onClick={verify} loading={busy}>
        Verify email
      </Button>
      {error ? resendForm : null}
      {footer}
    </div>
  );
}
