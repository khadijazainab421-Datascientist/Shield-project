import Link from "next/link";
import { Badge, SeverityBadge } from "@/components/ui/badge";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/states";
import { analysisErrorText, analysisStatuses } from "@/lib/analysis";
import type { AnalysisOut } from "@/lib/api/types";
import { formatDateTime } from "@/lib/format";

const linkClass = "text-ink transition-colors hover:text-accent-400";

function Result({ result }: { result: NonNullable<AnalysisOut["result"]> }) {
  const left = result.findings_total - result.findings.length;
  return (
    <>
      <CardBody>
        <p className="whitespace-pre-line text-sm leading-relaxed text-ink">{result.summary}</p>
      </CardBody>
      <ol aria-label="Findings in the order to fix them" className="divide-y divide-line border-t border-line">
        {result.findings.map((item, index) => (
          <li key={item.finding_id} className="px-5 py-4">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs tabular-nums text-ink-faint">{index + 1}</span>
              <h3 className="text-sm font-semibold">
                <Link href={`/vulnerabilities/${item.finding_id}`} className={linkClass}>
                  {item.title}
                </Link>
              </h3>
              <SeverityBadge severity={item.severity} />
              <span className="font-mono text-xs text-ink-faint">{item.hostname}</span>
            </div>
            <p className="mt-2 text-sm leading-relaxed text-ink-muted">{item.explanation}</p>
            <p className="mt-2 text-sm leading-relaxed text-ink-muted">
              <span className="font-medium text-ink">Why it matters: </span>
              {item.impact}
            </p>
            <p className="mt-2 text-sm font-medium text-ink">How to fix it</p>
            <ol className="mt-1 list-decimal space-y-1 pl-5 text-sm leading-relaxed text-ink-muted">
              {item.steps.map((step, position) => (
                <li key={position}>{step}</li>
              ))}
            </ol>
          </li>
        ))}
      </ol>
      <p className="border-t border-line px-5 py-3 text-xs leading-relaxed text-ink-faint">
        {left > 0 ? `${left} less severe findings are not included. ` : ""}
        Written by an AI model, which can be wrong. The findings, their severities, and their evidence come from the
        assessment. Check a change before you make it on a live site.
      </p>
    </>
  );
}

export function AnalysisDetail({ analysis }: { analysis: AnalysisOut }) {
  const status = analysisStatuses[analysis.status];
  return (
    <Card>
      <CardHeader
        title={analysis.hostname}
        description={
          <>
            <Link href={`/website-scans/${analysis.scan_id}`} className="hover:text-accent-400">
              Assessment
            </Link>{" "}
            · requested {formatDateTime(analysis.created_at)}
            {analysis.model ? ` · ${analysis.model}` : ""}
          </>
        }
        action={<Badge tone={status.tone}>{status.label}</Badge>}
      />
      {analysis.status === "ready" && analysis.result ? (
        <Result result={analysis.result} />
      ) : analysis.status === "failed" ? (
        <EmptyState title="The findings could not be explained" description={analysisErrorText(analysis.error)} />
      ) : analysis.status === "queued" ? (
        <EmptyState
          title="Waiting for the AI worker"
          description="This usually takes a few seconds. If it does not start, ask your operator whether the AI worker is running."
        />
      ) : (
        <EmptyState title="The findings are being explained" description="This can take a few minutes." />
      )}
    </Card>
  );
}
