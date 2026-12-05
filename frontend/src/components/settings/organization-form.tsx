"use client";

import { useState, type FormEvent } from "react";
import { useSession } from "@/components/providers/session-provider";
import { useToast } from "@/components/providers/toast-provider";
import { Button } from "@/components/ui/button";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { Field, Input } from "@/components/ui/input";
import { ApiError } from "@/lib/api/client";
import { organizationsApi } from "@/lib/api/organizations";

export function OrganizationForm() {
  const { me, can, refresh } = useSession();
  const toast = useToast();
  const [name, setName] = useState(me?.organization.name ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});

  if (!me) return null;
  const canUpdate = can("organization.update");

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    setFieldErrors({});
    try {
      await organizationsApi.update({ name: name.trim() });
      await refresh();
      toast.push({ tone: "success", title: "Organization saved" });
    } catch (cause) {
      if (cause instanceof ApiError) {
        setError(cause.message);
        setFieldErrors(cause.fieldErrors());
      } else {
        setError("An unexpected error occurred.");
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card>
      <CardHeader title="Organization" description="The workspace that owns your assets." />
      <CardBody>
        <form onSubmit={submit} className="space-y-4">
          <Field label="Name" htmlFor="org-name" error={fieldErrors.name}>
            <Input
              id="org-name"
              value={name}
              onChange={(event) => setName(event.target.value)}
              disabled={!canUpdate}
              required
            />
          </Field>
          <Field label="Slug" htmlFor="org-slug" hint="Set when the organization was created.">
            <Input id="org-slug" value={me.organization.slug} disabled readOnly />
          </Field>
          {error ? (
            <p className="text-xs text-danger" role="alert">
              {error}
            </p>
          ) : null}
          {canUpdate ? (
            <Button type="submit" loading={busy}>
              Save organization
            </Button>
          ) : (
            <p className="text-xs text-ink-faint">Only the organization owner can change its name.</p>
          )}
        </form>
      </CardBody>
    </Card>
  );
}
