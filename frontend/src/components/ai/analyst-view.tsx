"use client";

import { useState } from "react";
import { Bot, RefreshCw } from "lucide-react";
import { AnalysisDetail } from "@/components/ai/analysis-detail";
import { RequestAnalysisDialog } from "@/components/ai/request-analysis-dialog";
import { useSession } from "@/components/providers/session-provider";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardHeader } from "@/components/ui/card";
import { DataTable } from "@/components/ui/data-table";
import { PageHeader } from "@/components/ui/page-header";
import { PageSkeleton } from "@/components/ui/page-skeleton";
import { Pagination } from "@/components/ui/pagination";
import { PollingNotice } from "@/components/ui/polling-notice";
import { AuthRequired, EmptyState, ErrorState } from "@/components/ui/states";
import { useAiStatus, useAnalyses, useAnalysis } from "@/hooks/use-analyses";
import { usePoll } from "@/hooks/use-poll";
import { offsetParam, readOffset, useUrlParams } from "@/hooks/use-url-params";
import { analysisStatuses, isAnalysisPending } from "@/lib/analysis";
import type { AnalysisSummaryOut } from "@/lib/api/types";
import { formatDateTime } from "@/lib/format";
import type { DataTableColumn } from "@/lib/table";

const PAGE_SIZE = 10;

/**
 * `/ai-analyst`: one analysis (`?analysis=`, or else the newest) and the list
 * of the others. Nothing is sent to the AI service until a member asks for it.
 */
export function AnalystView() {
  const { status: sessionStatus, can } = useSession();
  const signedIn = sessionStatus === "authenticated";
  const { params, setParams } = useUrlParams();
  const offset = readOffset(params, PAGE_SIZE);
  const [requesting, setRequesting] = useState(false);

  const status = useAiStatus(signedIn);
  const analyses = useAnalyses(PAGE_SIZE, offset, signedIn);
  const page = analyses.data;
  const selected = params.get("analysis") ?? page?.items[0]?.id ?? null;
  const analysis = useAnalysis(selected, signedIn);
  const listed = usePoll(analyses, page?.items.some(isAnalysisPending) ?? false);
  const followed = usePoll(analysis, analysis.data ? isAnalysisPending(analysis.data) : false);

  const canRequest = can("analysis.create") && status.data?.available === true;
  const requestButton = (size: "sm" | "md") => (
    <Button size={size} icon={<Bot className="h-4 w-4" />} onClick={() => setRequesting(true)}>
      Explain findings
    </Button>
  );

  const columns: readonly DataTableColumn<AnalysisSummaryOut>[] = [
    {
      key: "hostname",
      header: "Asset",
      render: (row) => <span className="font-mono text-xs text-ink">{row.hostname}</span>,
    },
    {
      key: "created",
      header: "Requested",
      render: (row) => <span className="whitespace-nowrap text-xs">{formatDateTime(row.created_at)}</span>,
    },
    {
      key: "status",
      header: "Status",
      render: (row) => <Badge tone={analysisStatuses[row.status].tone}>{analysisStatuses[row.status].label}</Badge>,
    },
    {
      key: "open",
      header: "Actions",
      align: "right",
      render: (row) =>
        row.id === selected ? (
          <span className="text-xs text-ink-faint">Shown above</span>
        ) : (
          <Button
            variant="ghost"
            size="sm"
            aria-label={`Show the analysis of ${row.hostname} from ${formatDateTime(row.created_at)}`}
            onClick={() => setParams({ analysis: row.id })}
          >
            Show
          </Button>
        ),
    },
  ];

  return (
    <>
      <PageHeader
        title="AI Security Analyst"
        description="Explains an assessment's findings in plain language, and what to fix first."
        actions={
          signedIn ? (
            <>
              <Button
                variant="secondary"
                icon={<RefreshCw className="h-4 w-4" />}
                onClick={() => {
                  void analyses.reload();
                  void analysis.reload();
                }}
                loading={analyses.refreshing}
                disabled={analyses.status === "loading"}
              >
                Refresh
              </Button>
              {canRequest ? requestButton("md") : null}
            </>
          ) : undefined
        }
      />

      {!signedIn ? (
        <Card>
          <AuthRequired feature="Analyses" />
        </Card>
      ) : analyses.status === "error" ? (
        <Card>
          <ErrorState title="The analyses could not be loaded" error={analyses.error} onRetry={analyses.reload} />
        </Card>
      ) : !page || (!status.data && status.status !== "error") ? (
        <PageSkeleton label="Loading the analyses" />
      ) : (
        <>
          {status.data?.available === false ? (
            <Card className="mb-4">
              <EmptyState
                icon={<Bot className="h-5 w-5" />}
                title="The AI analyst is not set up"
                description="No AI service is connected to this platform, so no findings can be explained. The operator's runbook describes how to connect one."
              />
            </Card>
          ) : page.total === 0 ? (
            <Card>
              <EmptyState
                icon={<Bot className="h-5 w-5" />}
                title="Nothing has been explained yet"
                description="Choose a completed assessment. Its open findings are explained in plain language and put in the order to fix them."
                action={canRequest ? requestButton("sm") : undefined}
              />
            </Card>
          ) : null}

          {listed || followed ? <PollingNotice>An analysis is in progress</PollingNotice> : null}

          {selected ? (
            analysis.status === "error" ? (
              <Card>
                <ErrorState title="The analysis could not be loaded" error={analysis.error} onRetry={analysis.reload} />
              </Card>
            ) : analysis.data ? (
              <AnalysisDetail analysis={analysis.data} />
            ) : (
              <PageSkeleton label="Loading the analysis" />
            )
          ) : null}

          {page.total > 0 ? (
            <Card className="mt-6">
              <CardHeader title="All analyses" />
              <DataTable columns={columns} rows={page.items} rowKey={(row) => row.id} caption="Analyses" />
              <Pagination
                offset={offset}
                limit={PAGE_SIZE}
                total={page.total}
                count={page.items.length}
                onOffsetChange={(next) => setParams({ offset: offsetParam(next) })}
              />
            </Card>
          ) : null}
        </>
      )}

      {requesting ? (
        <RequestAnalysisDialog
          onClose={() => setRequesting(false)}
          onRequested={(created) => {
            setParams({ analysis: created.id, offset: null });
            void analyses.reload();
          }}
        />
      ) : null}
    </>
  );
}
