"use client";

import { useState, type FormEvent } from "react";
import { useToast } from "@/components/providers/toast-provider";
import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/dialog";
import { Field, Input, Select, Textarea } from "@/components/ui/input";
import { assetsApi } from "@/lib/api/assets";
import { ApiError } from "@/lib/api/client";
import type { AssetOut, AssetScheme, AssetType, UpdateAssetRequest } from "@/lib/api/types";

interface EditAssetDialogProps {
  asset: AssetOut;
  onClose: () => void;
  onSaved: (asset: AssetOut) => void;
}

/** The hostname as the API stores it, for comparing what was typed with what is stored. */
function comparableHostname(value: string): string {
  return value.trim().toLowerCase().replace(/\.$/, "");
}

/**
 * Edits the fields of an asset. It is mounted only while it is open, so the
 * fields always start from the asset as it is.
 *
 * Only the fields that changed are sent, as the API applies exactly those. A
 * change of hostname or scheme cancels the pending challenges and resets
 * ownership to pending, so the dialog says so before the change is saved.
 */
export function EditAssetDialog({ asset, onClose, onSaved }: EditAssetDialogProps) {
  const toast = useToast();
  const [name, setName] = useState(asset.name);
  const [type, setType] = useState<AssetType>(asset.type);
  const [hostname, setHostname] = useState(asset.hostname);
  const [scheme, setScheme] = useState<AssetScheme>(asset.scheme);
  const [notes, setNotes] = useState(asset.notes ?? "");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});

  const targetChanged = comparableHostname(hostname) !== asset.hostname || scheme !== asset.scheme;
  const changed =
    name.trim() !== asset.name ||
    type !== asset.type ||
    targetChanged ||
    notes.trim() !== (asset.notes ?? "");

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    const payload: UpdateAssetRequest = {};
    if (name.trim() !== asset.name) payload.name = name.trim();
    if (type !== asset.type) payload.type = type;
    if (comparableHostname(hostname) !== asset.hostname) payload.hostname = hostname.trim();
    if (scheme !== asset.scheme) payload.scheme = scheme;
    if (notes.trim() !== (asset.notes ?? "")) payload.notes = notes.trim() || null;

    setSaving(true);
    setError(null);
    setFieldErrors({});
    try {
      const updated = await assetsApi.update(asset.id, payload);
      const reset = asset.verification_status === "verified" && updated.verification_status !== "verified";
      toast.push({
        tone: "success",
        title: "Asset updated",
        description: reset ? `${updated.hostname} must be verified again.` : updated.hostname,
      });
      onSaved(updated);
      onClose();
    } catch (cause) {
      if (cause instanceof ApiError) {
        setError(cause.message);
        setFieldErrors(cause.fieldErrors());
      } else {
        setError("An unexpected error occurred.");
      }
    } finally {
      setSaving(false);
    }
  };

  return (
    <Dialog open onClose={onClose} title="Edit asset" description={`${asset.scheme}://${asset.hostname}`}>
      <form onSubmit={submit} className="space-y-4">
        <Field label="Hostname" htmlFor="edit-asset-hostname" error={fieldErrors.hostname}>
          <Input
            id="edit-asset-hostname"
            value={hostname}
            onChange={(event) => setHostname(event.target.value)}
            autoComplete="off"
            required
          />
        </Field>

        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Type" htmlFor="edit-asset-type" error={fieldErrors.type}>
            <Select
              id="edit-asset-type"
              value={type}
              onChange={(event) => setType(event.target.value as AssetType)}
            >
              <option value="website">Website</option>
              <option value="web_application">Web application</option>
            </Select>
          </Field>
          <Field label="Scheme" htmlFor="edit-asset-scheme" error={fieldErrors.scheme}>
            <Select
              id="edit-asset-scheme"
              value={scheme}
              onChange={(event) => setScheme(event.target.value as AssetScheme)}
            >
              <option value="https">https</option>
              <option value="http">http</option>
            </Select>
          </Field>
        </div>

        <Field label="Name" htmlFor="edit-asset-name" error={fieldErrors.name}>
          <Input
            id="edit-asset-name"
            value={name}
            onChange={(event) => setName(event.target.value)}
            autoComplete="off"
            required
          />
        </Field>

        <Field label="Notes (optional)" htmlFor="edit-asset-notes" error={fieldErrors.notes}>
          <Textarea
            id="edit-asset-notes"
            value={notes}
            onChange={(event) => setNotes(event.target.value)}
            placeholder="Why this asset is in scope"
          />
        </Field>

        {targetChanged ? (
          <p className="rounded-lg border border-warn/30 bg-warn/10 px-3 py-2 text-xs leading-relaxed text-warn">
            Changing the hostname or the scheme resets ownership to pending: the pending challenges are cancelled
            and the asset must be verified again before it can be assessed.
          </p>
        ) : null}

        {error ? (
          <p className="text-xs text-danger" role="alert">
            {error}
          </p>
        ) : null}

        <div className="flex justify-end gap-2 pt-1">
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" loading={saving} disabled={!changed}>
            Save changes
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
