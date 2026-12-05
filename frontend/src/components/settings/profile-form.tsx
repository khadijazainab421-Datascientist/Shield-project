"use client";

import { useState, type FormEvent } from "react";
import { useSession } from "@/components/providers/session-provider";
import { useToast } from "@/components/providers/toast-provider";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { Field, Input } from "@/components/ui/input";
import { authApi } from "@/lib/api/auth";
import { ApiError } from "@/lib/api/client";
import { formatDateTime } from "@/lib/format";

export function ProfileForm() {
  const { me, refresh } = useSession();
  const toast = useToast();
  const [fullName, setFullName] = useState(me?.user.full_name ?? "");
  const [busy, setBusy] = useState(false);
  const [resending, setResending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!me) return null;

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await authApi.updateProfile(fullName.trim());
      await refresh();
      toast.push({ tone: "success", title: "Profile saved" });
    } catch (cause) {
      setError(cause instanceof ApiError ? cause.message : "An unexpected error occurred.");
    } finally {
      setBusy(false);
    }
  };

  const resend = async () => {
    setResending(true);
    setError(null);
    try {
      const result = await authApi.resendVerification(me.user.email);
      toast.push({ tone: "info", title: "Verification email", description: result.message });
    } catch (cause) {
      setError(cause instanceof ApiError ? cause.message : "An unexpected error occurred.");
    } finally {
      setResending(false);
    }
  };

  return (
    <Card>
      <CardHeader title="Profile" description="Your name and sign-in address." />
      <CardBody className="space-y-5">
        <form onSubmit={submit} className="space-y-4">
          <Field label="Full name" htmlFor="profile-name">
            <Input
              id="profile-name"
              value={fullName}
              onChange={(event) => setFullName(event.target.value)}
              autoComplete="name"
              required
              minLength={1}
            />
          </Field>
          <Field label="Email" htmlFor="profile-email" hint="The address used to sign in.">
            <Input id="profile-email" value={me.user.email} disabled readOnly />
          </Field>
          <div className="flex flex-wrap items-center gap-3">
            <Button type="submit" loading={busy}>
              Save profile
            </Button>
            {error ? (
              <p className="text-xs text-danger" role="alert">
                {error}
              </p>
            ) : null}
          </div>
        </form>

        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-line pt-4">
          <div className="flex items-center gap-2 text-xs text-ink-muted">
            <span>Email status</span>
            {me.user.email_verified ? (
              <Badge tone="success">Verified</Badge>
            ) : (
              <Badge tone="warning">Not verified</Badge>
            )}
            <span className="text-ink-faint">Member since {formatDateTime(me.user.created_at)}</span>
          </div>
          {!me.user.email_verified ? (
            <Button variant="secondary" size="sm" onClick={resend} loading={resending}>
              Resend verification email
            </Button>
          ) : null}
        </div>
      </CardBody>
    </Card>
  );
}
