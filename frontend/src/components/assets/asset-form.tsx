"use client";

import { useState, type FormEvent } from "react";
import { Button } from "@/components/ui/button";
import { Field, Input, Select, Textarea } from "@/components/ui/input";
import { assetsApi } from "@/lib/api/assets";
import { ApiError } from "@/lib/api/client";
import type { AssetOut, AssetScheme, AssetType } from "@/lib/api/types";

interface AssetFormProps {
  /** Keeps the element ids unique when a dialog and a page both use the form. */
  idPrefix?: string;
  submitLabel?: string;
  onCreated: (asset: AssetOut) => void;
  onCancel: () => void;
}

/**
 * The fields of a new asset and the authorization attestation the API requires.
 * The dialog on the assets page and the `/assets/new` page both use this form;
 * the API validates every field and its message is shown as it is.
 */
export function AssetForm({ idPrefix = "asset", submitLabel = "Add asset", onCreated, onCancel }: AssetFormProps) {
  const [type, setType] = useState<AssetType>("website");
  const [hostname, setHostname] = useState("");
  const [scheme, setScheme] = useState<AssetScheme>("https");
  const [name, setName] = useState("");
  const [notes, setNotes] = useState("");
  const [attested, setAttested] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setSubmitting(true);
    setError(null);
    setFieldErrors({});
    try {
      onCreated(
        await assetsApi.create({
          type,
          hostname: hostname.trim(),
          scheme,
          name: name.trim() || null,
          notes: notes.trim() || null,
          authorization_attestation: attested,
        }),
      );
    } catch (cause) {
      if (cause instanceof ApiError) {
        setError(cause.message);
        setFieldErrors(cause.fieldErrors());
      } else {
        setError("An unexpected error occurred.");
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <form onSubmit={submit} className="space-y-4">
      <Field
        label="Hostname"
        htmlFor={`${idPrefix}-hostname`}
        error={fieldErrors.hostname}
        hint="For example app.example.com"
      >
        <Input
          id={`${idPrefix}-hostname`}
          value={hostname}
          onChange={(event) => setHostname(event.target.value)}
          placeholder="app.example.com"
          autoComplete="off"
          required
        />
      </Field>

      <div className="grid gap-4 sm:grid-cols-2">
        <Field label="Type" htmlFor={`${idPrefix}-type`} error={fieldErrors.type}>
          <Select
            id={`${idPrefix}-type`}
            value={type}
            onChange={(event) => setType(event.target.value as AssetType)}
          >
            <option value="website">Website</option>
            <option value="web_application">Web application</option>
          </Select>
        </Field>
        <Field label="Scheme" htmlFor={`${idPrefix}-scheme`} error={fieldErrors.scheme}>
          <Select
            id={`${idPrefix}-scheme`}
            value={scheme}
            onChange={(event) => setScheme(event.target.value as AssetScheme)}
          >
            <option value="https">https</option>
            <option value="http">http</option>
          </Select>
        </Field>
      </div>

      <Field label="Name (optional)" htmlFor={`${idPrefix}-name`} error={fieldErrors.name}>
        <Input
          id={`${idPrefix}-name`}
          value={name}
          onChange={(event) => setName(event.target.value)}
          placeholder="Customer portal"
          autoComplete="off"
        />
      </Field>

      <Field label="Notes (optional)" htmlFor={`${idPrefix}-notes`} error={fieldErrors.notes}>
        <Textarea
          id={`${idPrefix}-notes`}
          value={notes}
          onChange={(event) => setNotes(event.target.value)}
          placeholder="Why this asset is in scope"
        />
      </Field>

      <label className="flex items-start gap-2.5 rounded-lg border border-line bg-navy-900/50 p-3 text-xs leading-relaxed text-ink-muted">
        <input
          type="checkbox"
          checked={attested}
          onChange={(event) => setAttested(event.target.checked)}
          required
          className="mt-0.5 h-4 w-4 shrink-0 accent-accent"
        />
        <span>
          I confirm that my organization owns this hostname, or is authorized by its owner to assess it.
        </span>
      </label>

      {error ? (
        <p className="text-xs text-danger" role="alert">
          {error}
        </p>
      ) : null}

      <div className="flex justify-end gap-2 pt-1">
        <Button variant="ghost" onClick={onCancel}>
          Cancel
        </Button>
        <Button type="submit" loading={submitting}>
          {submitLabel}
        </Button>
      </div>
    </form>
  );
}
