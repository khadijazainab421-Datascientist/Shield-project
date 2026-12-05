"use client";

import { useState, type FormEvent } from "react";
import { Button } from "@/components/ui/button";
import { Field, Input } from "@/components/ui/input";
import { authApi } from "@/lib/api/auth";
import { ApiError } from "@/lib/api/client";

export function ResetPasswordForm({ token }: { token: string }) {
  const [newPassword, setNewPassword] = useState("");
  const [confirmation, setConfirmation] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState(false);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (newPassword !== confirmation) {
      setError("The two passwords do not match.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await authApi.resetPassword(token, newPassword);
      setDone(true);
    } catch (cause) {
      setError(cause instanceof ApiError ? cause.message : "An unexpected error occurred.");
    } finally {
      setBusy(false);
    }
  };

  if (!token) {
    return (
      <p className="text-sm text-ink-muted">
        Open the link from your reset email. It carries the token needed to set a new password.
      </p>
    );
  }

  if (done) {
    return <p className="text-sm text-ink-muted">Your password has been reset. Sign in with the new password.</p>;
  }

  return (
    <form onSubmit={submit} className="space-y-4">
      <Field label="New password" htmlFor="reset-password" hint="At least 12 characters.">
        <Input
          id="reset-password"
          type="password"
          value={newPassword}
          onChange={(event) => setNewPassword(event.target.value)}
          autoComplete="new-password"
          required
        />
      </Field>
      <Field label="Confirm new password" htmlFor="reset-confirm">
        <Input
          id="reset-confirm"
          type="password"
          value={confirmation}
          onChange={(event) => setConfirmation(event.target.value)}
          autoComplete="new-password"
          required
        />
      </Field>
      {error ? (
        <p className="text-xs text-danger" role="alert">
          {error}
        </p>
      ) : null}
      <Button type="submit" className="w-full" loading={busy}>
        Reset password
      </Button>
    </form>
  );
}
