"use client";

import { useState, type FormEvent } from "react";
import { useToast } from "@/components/providers/toast-provider";
import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/dialog";
import { Field, Input, Select, Textarea } from "@/components/ui/input";
import { assetsApi } from "@/lib/api/assets";
import { ApiError } from "@/lib/api/client";
import type { AssetOut, AssetScheme, AssetType } from "@/lib/api/types";

interface CreateAssetDialogProps {
  open: boolean;
  onClose: () => void;
  onCreated: (asset: AssetOut) => void;
}

export function CreateAssetDialog({ open, onClose, onCreated }: CreateAssetDialogProps) {
  const toast = useToast();
  const [type, setType] = useState<AssetType>("website");
  const [hostname, setHostname] = useState("");
  const [scheme, setScheme] = useState<AssetScheme>("https");
  const [name, setName] = useState("");
  const [notes, setNotes] = useState("");
  const [attested, setAttested] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});

  const reset = () => {
    setType("website");
    setHostname("");
    setScheme("https");
    setName("");
    setNotes("");
    setAttested(false);
    setError(null);
    setFieldErrors({});
  };

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setSubmitting(true);
    setError(null);
    setFieldErrors({});
    try {
      const asset = await assetsApi.create({
        type,
        hostname: hostname.trim(),
        scheme,
        name: name.trim() || null,
        notes: notes.trim() || null,
        authorization_attestation: attested,
      });
      toast.push({
        tone: "success",
        title: "Asset added",
        description: `${asset.hostname} is pending ownership verification.`,
      });
      reset();
      onCreated(asset);
      onClose();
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
    <Dialog
      open={open}
      onClose={onClose}
      title="Add an asset"
      description="Only add hostnames your organization owns or is authorized to assess."
    >
      <form onSubmit={submit} className="space-y-4">
        <Field
          label="Hostname"
          htmlFor="asset-hostname"
          error={fieldErrors.hostname}
          hint="For example app.example.com"
        >
          <Input
            id="asset-hostname"
            value={hostname}
            onChange={(event) => setHostname(event.target.value)}
            placeholder="app.example.com"
            autoComplete="off"
            required
          />
        </Field>

        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Type" htmlFor="asset-type">
            <Select
              id="asset-type"
              value={type}
              onChange={(event) => setType(event.target.value as AssetType)}
            >
              <option value="website">Website</option>
              <option value="web_application">Web application</option>
            </Select>
          </Field>
          <Field label="Scheme" htmlFor="asset-scheme">
            <Select
              id="asset-scheme"
              value={scheme}
              onChange={(event) => setScheme(event.target.value as AssetScheme)}
            >
              <option value="https">https</option>
              <option value="http">http</option>
            </Select>
          </Field>
        </div>

        <Field label="Name (optional)" htmlFor="asset-name">
          <Input
            id="asset-name"
            value={name}
            onChange={(event) => setName(event.target.value)}
            placeholder="Customer portal"
            autoComplete="off"
          />
        </Field>

        <Field label="Notes (optional)" htmlFor="asset-notes">
          <Textarea
            id="asset-notes"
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
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" loading={submitting}>
            Add asset
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
