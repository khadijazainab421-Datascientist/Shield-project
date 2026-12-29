"use client";

import { useState, type FormEvent } from "react";
import { useSession } from "@/components/providers/session-provider";
import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/dialog";
import { Field, Input } from "@/components/ui/input";
import { ApiError } from "@/lib/api/client";
import { organizationsApi } from "@/lib/api/organizations";
import type { OrganizationOut } from "@/lib/api/types";

/** What the owner is told before confirming (plan Section 5.3, "Deleting an organization"). */
const CONSEQUENCES = [
  "Every member, you included, is signed out at once and can no longer sign in.",
  "Assessments that have not finished are cancelled.",
  "Assets, assessments, findings, reports and notifications become inaccessible at once. The operator of this service then erases them.",
  "Audit records are not erased with the organization. They are kept for the audit retention period, and are no longer visible in the product.",
  "Existing backups are not rewritten. They expire under the operator's backup rotation.",
];

export function DeleteOrganizationDialog({
  organization,
  onClose,
}: {
  organization: OrganizationOut;
  onClose: () => void;
}) {
  const { endSession } = useSession();
  const [slug, setSlug] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [errors, setErrors] = useState<{ slug?: string; password?: string; form?: string }>({});

  const matches = slug.trim().toLowerCase() === organization.slug;
  // The request cannot be recalled once it is sent, so the dialog stays until it is answered.
  const close = () => {
    if (!busy) onClose();
  };

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (!matches || !password || busy) return;
    setBusy(true);
    setErrors({});
    try {
      const { message } = await organizationsApi.requestDeletion({ password, slug: slug.trim() });
      // The API has revoked this session with all the others.
      endSession(message);
    } catch (cause) {
      const message = cause instanceof ApiError ? cause.message : "An unexpected error occurred.";
      const code = cause instanceof ApiError ? cause.code : null;
      setPassword("");
      setErrors(
        code === "invalid_password" ? { password: message } : code === "slug_mismatch" ? { slug: message } : { form: message },
      );
      setBusy(false);
    }
  };

  return (
    <Dialog open onClose={close} title={`Delete ${organization.name}?`} description="Read this before you confirm.">
      <ul className="list-disc space-y-1.5 pl-4 text-xs leading-relaxed text-ink-muted">
        {CONSEQUENCES.map((item) => (
          <li key={item}>{item}</li>
        ))}
      </ul>
      <form onSubmit={submit} className="mt-5 space-y-4">
        <Field
          label={`Type ${organization.slug} to confirm`}
          htmlFor="delete-organization-slug"
          error={errors.slug}
        >
          <Input
            id="delete-organization-slug"
            value={slug}
            onChange={(event) => setSlug(event.target.value)}
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            required
          />
        </Field>
        <Field label="Your password" htmlFor="delete-organization-password" error={errors.password}>
          <Input
            id="delete-organization-password"
            type="password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            autoComplete="current-password"
            required
          />
        </Field>
        {errors.form ? (
          <p className="text-xs text-danger" role="alert">
            {errors.form}
          </p>
        ) : null}
        <div className="flex justify-end gap-2">
          <Button variant="ghost" onClick={close} disabled={busy}>
            Cancel
          </Button>
          <Button type="submit" variant="danger" loading={busy} disabled={!matches || !password}>
            Delete organization
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
