"use client";

import { useState } from "react";
import Link from "next/link";
import { ArrowLeft, ExternalLink, RefreshCw } from "lucide-react";
import { CveNotice } from "@/components/findings/cve-notice";
import { TriageForm } from "@/components/findings/triage-form";
import { useSession } from "@/components/providers/session-provider";
import { Badge, EvidenceBadge, SeverityBadge, TriageBadge } from "@/components/ui/badge";
import { Breadcrumb } from "@/components/ui/breadcrumb";
import { Button } from "@/components/ui/button";
import { ButtonLink } from "@/components/ui/button-link";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import { DescriptionList, DescriptionRow } from "@/components/ui/description-list";
import { PageHeader } from "@/components/ui/page-header";
import { Pagination } from "@/components/ui/pagination";
import { Skeleton } from "@/components/ui/skeleton";
import { AuthRequired, EmptyState, ErrorState } from "@/components/ui/states";
import { useFinding, useFindingEvents } from "@/hooks/use-findings";
import { useMemberIndex } from "@/hooks/use-members";
import { ApiError } from "@/lib/api/client";
import type { FindingEventOut, FindingOut, MemberOut } from "@/lib/api/types";
import { evidenceLines, readReference } from "@/lib/evidence";
import { formatDateTime, shortId } from "@/lib/format";
import { findingEventLabels, triageLabels } from "@/lib/labels";
import { notFoundError } from "@/lib/not-found";

const EVENTS_PAGE_SIZE = 20;

const linkClass = "transition-colors hover:text-accent-400";

function RuleText({ title, text }: { title: string; text: string }) {
  if (!text) return null;
  return (
    <Card className="mb-6">
      <CardHeader title={title} />
      <CardBody>
        <p className="text-sm leading-relaxed whitespace-pre-line text-ink">{text}</p>
      </CardBody>
    </Card>
  );
}

/** The stored evidence, printed as text: one line per value, nothing interpreted. */
function EvidenceCard({ evidence }: { evidence: Record<string, unknown> }) {
  const lines = evidenceLines(evidence);
  return (
    <Card className="mb-6">
      <CardHeader title="Evidence" description="What the scanner recorded, exactly as it was stored." />
      <CardBody>
        {lines.length === 0 ? (
          <p className="text-sm text-ink-muted">No evidence was stored.</p>
        ) : (
          <ul aria-label="Stored evidence" className="space-y-1 rounded-lg border border-line bg-navy-900/50 p-3">
            {lines.map((line, index) => (
              <li key={index} className="break-all font-mono text-xs leading-relaxed text-ink">
                {line}
              </li>
            ))}
          </ul>
        )}
      </CardBody>
    </Card>
  );
}

/** The rule's references. Only an absolute http or https address becomes a link. */
function ReferencesCard({ references }: { references: unknown[] }) {
  if (!Array.isArray(references) || references.length === 0) return null;
  return (
    <Card className="mb-6">
      <CardHeader title="References" />
      <CardBody>
        <ul className="space-y-2">
          {references.map((value, index) => {
            const reference = readReference(value);
            return (
              <li key={index} className="text-sm">
                {reference.url ? (
                  <a
                    href={reference.url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 text-accent-400 transition-colors hover:text-accent"
                  >
                    {reference.name}
                    <ExternalLink className="h-3.5 w-3.5" aria-hidden />
                  </a>
                ) : (
                  <span className="text-ink">
                    {reference.name}
                    {reference.urlText ? (
                      <span className="ml-2 font-mono text-xs text-ink-muted">{reference.urlText}</span>
                    ) : null}
                  </span>
                )}
              </li>
            );
          })}
        </ul>
      </CardBody>
    </Card>
  );
}

function actorName(
  userId: string | null,
  members: Map<string, MemberOut>,
  viewerId: string | null,
): string {
  if (userId === null) return "not recorded";
  if (userId === viewerId) return "you";
  const member = members.get(userId);
  return member ? (member.full_name ?? member.email) : "another member of your organization";
}

function FindingFactsCard({
  finding,
  members,
  viewerId,
}: {
  finding: FindingOut;
  members: Map<string, MemberOut>;
  viewerId: string | null;
}) {
  return (
    <Card className="mb-6">
      <CardHeader title="Details" />
      <CardBody>
        <DescriptionList>
          <DescriptionRow label="Asset">
            {finding.asset_deleted ? (
              <span className="font-mono text-xs text-ink-muted">{finding.asset_hostname} (deleted)</span>
            ) : (
              <Link href={`/assets/${finding.asset_id}`} className={`font-mono text-xs text-ink ${linkClass}`}>
                {finding.asset_hostname}
              </Link>
            )}
          </DescriptionRow>
          <DescriptionRow label="Rule">
            <span className="font-mono text-xs">{finding.rule_id}</span>
            <span className="ml-2 text-xs text-ink-muted">version {finding.rule_version}</span>
          </DescriptionRow>
          <DescriptionRow label="Severity">
            <SeverityBadge severity={finding.severity} />
          </DescriptionRow>
          <DescriptionRow label="Evidence">
            <EvidenceBadge status={finding.evidence_status} />
          </DescriptionRow>
          <DescriptionRow label="Triage">
            <TriageBadge status={finding.triage_status} />
          </DescriptionRow>
          <DescriptionRow label="In latest assessment">
            {finding.detected_in_latest ? <Badge tone="success">Yes</Badge> : <Badge tone="neutral">No</Badge>}
          </DescriptionRow>
          <DescriptionRow label="First seen">
            {formatDateTime(finding.first_seen_at)} ·{" "}
            <Link href={`/website-scans/${finding.first_scan_id}`} className={`font-mono text-xs ${linkClass}`}>
              assessment {shortId(finding.first_scan_id)}
            </Link>
          </DescriptionRow>
          <DescriptionRow label="Last seen">
            {formatDateTime(finding.last_seen_at)} ·{" "}
            <Link href={`/website-scans/${finding.last_scan_id}`} className={`font-mono text-xs ${linkClass}`}>
              assessment {shortId(finding.last_scan_id)}
            </Link>
          </DescriptionRow>
          <DescriptionRow label="Triaged">
            {finding.triaged_at
              ? `${formatDateTime(finding.triaged_at)} · ${actorName(finding.triaged_by_user_id, members, viewerId)}`
              : "Not triaged yet"}
          </DescriptionRow>
        </DescriptionList>
      </CardBody>
    </Card>
  );
}

function EventRow({
  event,
  members,
  viewerId,
}: {
  event: FindingEventOut;
  members: Map<string, MemberOut>;
  viewerId: string | null;
}) {
  const label = findingEventLabels[event.event_type] ?? event.event_type;
  const change =
    event.previous_status && event.new_status
      ? `${triageLabels[event.previous_status]} → ${triageLabels[event.new_status]}`
      : null;
  return (
    <li className="px-5 py-3.5">
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
        <p className="text-sm font-medium text-ink">{label}</p>
        {change ? <span className="text-xs text-ink-muted">{change}</span> : null}
      </div>
      {event.note ? <p className="mt-1 text-sm whitespace-pre-line text-ink-muted">{event.note}</p> : null}
      <p className="mt-1 text-xs text-ink-faint">
        {formatDateTime(event.created_at)} · {actorName(event.actor_user_id, members, viewerId)}
      </p>
    </li>
  );
}

/**
 * `/vulnerabilities/[id]`: one finding with its rule texts, its stored
 * evidence, its triage, and its history. The evidence is printed as text; only
 * the triage form writes anything.
 */
export function FindingDetailView({ findingId }: { findingId: string }) {
  const { status, can, me } = useSession();
  const signedIn = status === "authenticated";
  const canTriage = can("finding.triage");

  const finding = useFinding(findingId, signedIn);
  const data = finding.data;
  const [offset, setOffset] = useState(0);
  const events = useFindingEvents(findingId, { limit: EVENTS_PAGE_SIZE, offset }, signedIn);
  const members = useMemberIndex(signedIn);
  const notFound = finding.error instanceof ApiError && finding.error.status === 404;

  const header = (
    <>
      <Breadcrumb items={[{ label: "Vulnerabilities", href: "/vulnerabilities" }, { label: data?.rule_id ?? shortId(findingId) }]} />
      <PageHeader
        title={data?.title ?? "Finding"}
        badge={
          data ? (
            <span className="flex flex-wrap items-center gap-1.5">
              <SeverityBadge severity={data.severity} />
              <EvidenceBadge status={data.evidence_status} />
              <TriageBadge status={data.triage_status} />
            </span>
          ) : (
            <Badge tone="neutral">{shortId(findingId)}</Badge>
          )
        }
        description={data ? `${data.rule_id} on ${data.asset_hostname}` : `Finding ${shortId(findingId)}`}
        actions={
          signedIn ? (
            <>
              <ButtonLink href="/vulnerabilities" variant="ghost">
                <ArrowLeft className="h-4 w-4" />
                All findings
              </ButtonLink>
              {data ? (
                <ButtonLink href={`/vulnerabilities?rule_id=${encodeURIComponent(data.rule_id)}`} variant="secondary">
                  All {data.rule_id} findings
                </ButtonLink>
              ) : null}
              <Button
                variant="secondary"
                icon={<RefreshCw className="h-4 w-4" />}
                onClick={finding.reload}
                loading={finding.refreshing}
                disabled={finding.status === "loading"}
              >
                Refresh
              </Button>
            </>
          ) : undefined
        }
      />
    </>
  );

  if (!signedIn) {
    return (
      <>
        {header}
        <Card>
          <AuthRequired feature="Findings" />
        </Card>
      </>
    );
  }

  if (finding.status === "error") {
    return (
      <>
        {header}
        <Card>
          <ErrorState
            title={notFound ? "Finding not found" : "The finding could not be loaded"}
            error={notFound ? notFoundError("finding") : finding.error}
            onRetry={notFound ? undefined : finding.reload}
          />
        </Card>
      </>
    );
  }

  if (!data) {
    return (
      <>
        {header}
        <Card>
          <CardBody className="space-y-3" aria-busy="true" aria-label="Loading the finding">
            {[0, 1, 2, 3, 4, 5].map((row) => (
              <Skeleton key={row} className="h-6 w-full" />
            ))}
          </CardBody>
        </Card>
      </>
    );
  }

  const eventPage = events.data;
  const reloadAll = () => {
    void finding.reload();
    void events.reload();
  };

  return (
    <>
      {header}

      <CveNotice />
      <FindingFactsCard finding={data} members={members.index} viewerId={me?.user.id ?? null} />
      <RuleText title="What it means" text={data.description} />
      <EvidenceCard evidence={data.evidence} />
      <RuleText title="Remediation" text={data.remediation} />
      <RuleText title="How to verify" text={data.verification_steps} />
      <ReferencesCard references={data.references} />

      <Card className="mb-6">
        <CardHeader title="Triage" description="The status and the reason behind it, shown in the finding's history." />
        <CardBody>
          <TriageForm
            key={`${data.triage_status}|${data.triage_note ?? ""}`}
            finding={data}
            canTriage={canTriage}
            onSaved={reloadAll}
          />
        </CardBody>
      </Card>

      <Card>
        <CardHeader title="History" description="Every change to the triage status, newest first." />
        {events.status === "error" ? (
          <ErrorState title="The history could not be loaded" error={events.error} onRetry={events.reload} />
        ) : events.status === "loading" ? (
          <CardBody className="space-y-3" aria-busy="true" aria-label="Loading the history">
            {[0, 1, 2].map((row) => (
              <Skeleton key={row} className="h-10 w-full" />
            ))}
          </CardBody>
        ) : eventPage && eventPage.total === 0 ? (
          <EmptyState title="No history yet" description="A change to the triage status is recorded here." />
        ) : (
          <ul aria-label="History of the finding" className="divide-y divide-line">
            {(eventPage?.items ?? []).map((event) => (
              <EventRow key={event.id} event={event} members={members.index} viewerId={me?.user.id ?? null} />
            ))}
          </ul>
        )}
        {eventPage && eventPage.total > 0 ? (
          <Pagination
            offset={offset}
            limit={EVENTS_PAGE_SIZE}
            total={eventPage.total}
            count={eventPage.items.length}
            onOffsetChange={setOffset}
          />
        ) : null}
      </Card>
    </>
  );
}
