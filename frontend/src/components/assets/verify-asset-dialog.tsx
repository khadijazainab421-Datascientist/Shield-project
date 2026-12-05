"use client";

import { useState } from "react";
import { Check, Copy, FileText, Globe } from "lucide-react";
import { useToast } from "@/components/providers/toast-provider";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/dialog";
import { assetsApi } from "@/lib/api/assets";
import { ApiError } from "@/lib/api/client";
import type { AssetOut, ChallengeOut, VerificationAttemptOut, VerificationMethod } from "@/lib/api/types";
import { cn } from "@/lib/cn";
import { formatDateTime } from "@/lib/format";

interface VerifyAssetDialogProps {
  asset: AssetOut | null;
  onClose: () => void;
  onVerified: () => void;
}

const METHODS: { value: VerificationMethod; label: string; hint: string; icon: typeof Globe }[] = [
  { value: "dns_txt", label: "DNS TXT record", hint: "Add one record to the zone.", icon: Globe },
  { value: "http_file", label: "File on the website", hint: "Serve one file over HTTPS.", icon: FileText },
];

export function VerifyAssetDialog({ asset, onClose, onVerified }: VerifyAssetDialogProps) {
  const toast = useToast();
  const [method, setMethod] = useState<VerificationMethod>("dns_txt");
  const [challenge, setChallenge] = useState<ChallengeOut | null>(null);
  const [attempt, setAttempt] = useState<VerificationAttemptOut | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  if (!asset) return null;

  const describe = (cause: unknown) =>
    cause instanceof ApiError ? cause.message : "An unexpected error occurred.";

  const issue = async () => {
    setBusy(true);
    setError(null);
    setAttempt(null);
    try {
      setChallenge(await assetsApi.issueChallenge(asset.id, method));
    } catch (cause) {
      setError(describe(cause));
    } finally {
      setBusy(false);
    }
  };

  const check = async () => {
    if (!challenge) return;
    setBusy(true);
    setError(null);
    try {
      const result = await assetsApi.verify(asset.id, challenge.id);
      setAttempt(result);
      if (result.verification.status === "verified") {
        toast.push({ tone: "success", title: "Ownership verified", description: asset.hostname });
        onVerified();
      }
    } catch (cause) {
      setError(describe(cause));
    } finally {
      setBusy(false);
    }
  };

  const copy = async (value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      // The clipboard is unavailable; the value stays selectable on screen.
    }
  };

  const verified = attempt?.verification.status === "verified";

  return (
    <Dialog
      open
      onClose={onClose}
      title={`Verify ${asset.hostname}`}
      description="Prove that your organization controls this hostname."
    >
      {!challenge ? (
        <div className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-2">
            {METHODS.map((option) => {
              const Icon = option.icon;
              const selected = method === option.value;
              return (
                <button
                  key={option.value}
                  type="button"
                  onClick={() => setMethod(option.value)}
                  aria-pressed={selected}
                  className={cn(
                    "rounded-lg border p-3 text-left transition-all duration-200",
                    selected
                      ? "border-accent bg-accent/10"
                      : "border-line bg-navy-900/50 hover:border-navy-600",
                  )}
                >
                  <Icon className={cn("h-4 w-4", selected ? "text-accent" : "text-ink-faint")} />
                  <p className="mt-2 text-sm font-medium text-ink">{option.label}</p>
                  <p className="mt-0.5 text-xs text-ink-muted">{option.hint}</p>
                </button>
              );
            })}
          </div>
          {error ? (
            <p className="text-xs text-danger" role="alert">
              {error}
            </p>
          ) : null}
          <div className="flex justify-end gap-2">
            <Button variant="ghost" onClick={onClose}>
              Cancel
            </Button>
            <Button onClick={issue} loading={busy}>
              Issue challenge
            </Button>
          </div>
        </div>
      ) : (
        <div className="space-y-4">
          <p className="text-xs leading-relaxed text-ink-muted">{challenge.instructions}</p>

          <div className="space-y-2 rounded-lg border border-line bg-navy-900/60 p-3">
            <div>
              <p className="text-[11px] uppercase tracking-wider text-ink-faint">
                {challenge.method === "dns_txt" ? "Record name" : "File URL"}
              </p>
              <p className="mt-0.5 break-all font-mono text-xs text-ink">
                {challenge.record_name ?? challenge.file_url}
              </p>
            </div>
            <div>
              <p className="text-[11px] uppercase tracking-wider text-ink-faint">Value</p>
              <div className="mt-0.5 flex items-start gap-2">
                <p className="min-w-0 flex-1 break-all font-mono text-xs text-ink">{challenge.value}</p>
                <button
                  type="button"
                  onClick={() => void copy(challenge.value)}
                  className="shrink-0 rounded-md border border-line p-1 text-ink-faint transition-colors hover:text-ink"
                  aria-label="Copy value"
                >
                  {copied ? <Check className="h-3.5 w-3.5 text-ok" /> : <Copy className="h-3.5 w-3.5" />}
                </button>
              </div>
            </div>
            <p className="text-[11px] text-ink-faint">Expires {formatDateTime(challenge.expires_at)}</p>
          </div>

          {attempt ? (
            <div className="rounded-lg border border-line bg-navy-900/40 p-3 text-xs">
              <div className="flex items-center gap-2">
                <Badge tone={verified ? "success" : "danger"}>
                  {verified ? "Verified" : "Not verified"}
                </Badge>
                <span className="text-ink-faint">
                  {attempt.verification.attempts_remaining} attempt
                  {attempt.verification.attempts_remaining === 1 ? "" : "s"} left
                </span>
              </div>
              {attempt.verification.failure_reason ? (
                <p className="mt-2 text-ink-muted">{attempt.verification.failure_reason}</p>
              ) : null}
            </div>
          ) : null}

          {error ? (
            <p className="text-xs text-danger" role="alert">
              {error}
            </p>
          ) : null}

          <div className="flex flex-wrap justify-end gap-2">
            <Button variant="ghost" onClick={onClose}>
              {verified ? "Done" : "Close"}
            </Button>
            {!verified ? (
              <>
                <Button
                  variant="secondary"
                  onClick={() => {
                    setChallenge(null);
                    setAttempt(null);
                    setError(null);
                  }}
                  disabled={busy}
                >
                  New challenge
                </Button>
                <Button onClick={check} loading={busy}>
                  Check now
                </Button>
              </>
            ) : null}
          </div>
        </div>
      )}
    </Dialog>
  );
}
