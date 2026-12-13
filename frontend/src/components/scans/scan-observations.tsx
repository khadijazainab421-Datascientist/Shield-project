"use client";

import { Badge } from "@/components/ui/badge";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { readObservations, type ScanObservation } from "@/lib/scan-summary";

function kindLabel(observation: ScanObservation): string {
  if (observation.kind === "not_assessed") return "Not assessed";
  if (observation.kind === "truncated") return "Truncated";
  return observation.kind;
}

/**
 * The records the scanner kept besides its findings: observations, the check
 * groups it could not assess, and whether any record was dropped because the
 * list is bounded. They are printed as the API stored them, as text.
 */
export function ScanObservationsCard({ observations }: { observations: unknown }) {
  const records = readObservations(observations);
  if (records.length === 0) return null;

  return (
    <Card className="mb-6">
      <CardHeader
        title="Observations"
        description="What the scanner recorded besides its findings, including the checks it could not carry out."
      />
      <CardBody>
        <details className="group">
          <summary className="cursor-pointer text-sm text-ink-muted transition-colors hover:text-ink">
            Show {records.length} {records.length === 1 ? "record" : "records"}
          </summary>
          <ul className="mt-3 max-h-[28rem] space-y-3 overflow-y-auto pr-1">
            {records.map((record, index) => (
              <li key={index} className="rounded-lg border border-line bg-navy-900/50 px-3 py-2">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge tone={record.kind === "not_assessed" ? "warning" : "neutral"}>{kindLabel(record)}</Badge>
                  {record.host ? <span className="font-mono text-xs text-ink-muted">{record.host}</span> : null}
                </div>
                {record.lines.length > 0 ? (
                  <ul className="mt-2 space-y-0.5">
                    {record.lines.map((line, lineIndex) => (
                      <li key={lineIndex} className="break-all font-mono text-[11px] leading-relaxed text-ink-muted">
                        {line}
                      </li>
                    ))}
                  </ul>
                ) : null}
              </li>
            ))}
          </ul>
        </details>
      </CardBody>
    </Card>
  );
}
