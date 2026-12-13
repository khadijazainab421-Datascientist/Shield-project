"use client";

import { useState, type FormEvent } from "react";
import { useToast } from "@/components/providers/toast-provider";
import { TriageBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Field, Select, Textarea } from "@/components/ui/input";
import { findingsApi } from "@/lib/api/findings";
import { ApiError } from "@/lib/api/client";
import type { FindingOut, TriageStatus } from "@/lib/api/types";
import { NOTE_REQUIRED_STATUSES, TRIAGE_STATUSES, triageLabels } from "@/lib/labels";

/** The most characters the API accepts in a triage note. */
export const NOTE_MAX_LENGTH = 2000;

interface TriageFormProps {
  finding: FindingOut;
  /** Whether the signed-in user holds `finding.triage`. */
  canTriage: boolean;
  /** The finding and its history were changed: read both again. */
  onSaved: () => void;
}

/**
 * The triage status and note of one finding. The fields start from the stored
 * values; the caller gives the form a key made of them, so a finding that was
 * read again starts the form afresh.
 *
 * Both fields are always sent, as the API requires; an empty note clears the
 * stored one. A status that needs a reason is refused here and by the API
 * when the note is empty.
 */
export function TriageForm({ finding, canTriage, onSaved }: TriageFormProps) {
  const toast = useToast();
  const [triageStatus, setTriageStatus] = useState<TriageStatus>(finding.triage_status);
  const [note, setNote] = useState(finding.triage_note ?? "");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const storedNote = finding.triage_note ?? "";
  const unchanged = triageStatus === finding.triage_status && note.trim() === storedNote.trim();
  const noteRequired = NOTE_REQUIRED_STATUSES.includes(triageStatus);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    const trimmed = note.trim();
    if (noteRequired && trimmed === "") {
      setError(`A note is required when the status is ${triageLabels[triageStatus].toLowerCase()}.`);
      return;
    }
    setSaving(true);
    setError(null);
    try {
      await findingsApi.triage(finding.id, { triage_status: triageStatus, triage_note: trimmed || null });
      toast.push({
        tone: "success",
        title: "Triage saved",
        description: `${finding.rule_id} on ${finding.asset_hostname} is now ${triageLabels[triageStatus].toLowerCase()}.`,
      });
      onSaved();
    } catch (cause) {
      setError(cause instanceof ApiError ? cause.message : "An unexpected error occurred.");
    } finally {
      setSaving(false);
    }
  };

  if (!canTriage) {
    return (
      <div className="space-y-3">
        <div className="flex items-center gap-2">
          <TriageBadge status={finding.triage_status} />
        </div>
        <p className="text-sm whitespace-pre-line text-ink">{finding.triage_note ?? "No note."}</p>
        <p className="text-xs text-ink-faint">
          Your role cannot change the triage status. An analyst or an administrator of your organization can.
        </p>
      </div>
    );
  }

  return (
    <form onSubmit={submit} className="space-y-4">
      <Field label="Triage status" htmlFor="triage-status">
        <Select
          id="triage-status"
          value={triageStatus}
          onChange={(event) => {
            setTriageStatus(event.target.value as TriageStatus);
            setError(null);
          }}
        >
          {TRIAGE_STATUSES.map((value) => (
            <option key={value} value={value}>
              {triageLabels[value]}
            </option>
          ))}
        </Select>
      </Field>

      <Field
        label="Note"
        htmlFor="triage-note"
        hint={noteRequired ? "Required for this status: say why." : "Optional. Stored with the change."}
      >
        <Textarea
          id="triage-note"
          value={note}
          onChange={(event) => setNote(event.target.value)}
          maxLength={NOTE_MAX_LENGTH}
          rows={4}
          placeholder="Why this status"
        />
        <p className="mt-1 text-right text-[11px] text-ink-faint">
          {note.length} / {NOTE_MAX_LENGTH}
        </p>
      </Field>

      {error ? (
        <p className="text-xs text-danger" role="alert">
          {error}
        </p>
      ) : null}

      <div className="flex justify-end gap-2">
        <Button
          variant="ghost"
          disabled={unchanged || saving}
          onClick={() => {
            setTriageStatus(finding.triage_status);
            setNote(storedNote);
            setError(null);
          }}
        >
          Reset
        </Button>
        <Button type="submit" loading={saving} disabled={unchanged}>
          Save triage
        </Button>
      </div>
    </form>
  );
}
