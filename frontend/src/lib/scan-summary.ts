import type { ScanOut, Severity } from "@/lib/api/types";
import { checkGroupLabels, SEVERITIES } from "@/lib/labels";
import { evidenceLines } from "@/lib/evidence";

/**
 * Readers for the free-form parts of an assessment: the stored summary, the
 * configuration, and the observations. The API returns them as stored; a field
 * that is absent or of another type reads as `null` and is shown as a dash.
 * Nothing is estimated or recomputed here.
 */

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function count(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function text(value: unknown): string | null {
  return typeof value === "string" && value !== "" ? value : null;
}

function flag(value: unknown): boolean | null {
  return typeof value === "boolean" ? value : null;
}

export interface StoredHost {
  hostname: string;
  assessed: boolean | null;
  httpsAvailable: boolean | null;
  finalUrl: string | null;
  findings: number | null;
  notAssessed: number | null;
}

export interface StoredFindings {
  total: number | null;
  new: number | null;
  updated: number | null;
  reopened: number | null;
  bySeverity: Record<Severity, number | null> | null;
}

export interface StoredSummary {
  postureScore: number | null;
  durationMs: number | null;
  ruleCatalogVersion: string | null;
  truncatedByDeadline: boolean | null;
  requests: { http: number | null; tls: number | null; dns: number | null } | null;
  findings: StoredFindings | null;
  components: number | null;
  hosts: StoredHost[];
}

function readHosts(value: unknown): StoredHost[] {
  if (!Array.isArray(value)) return [];
  const hosts: StoredHost[] = [];
  for (const item of value) {
    if (!isRecord(item)) continue;
    const hostname = text(item.hostname);
    if (hostname === null) continue;
    hosts.push({
      hostname,
      assessed: flag(item.assessed),
      httpsAvailable: flag(item.https_available),
      finalUrl: text(item.final_url),
      findings: count(item.findings),
      notAssessed: count(item.not_assessed),
    });
  }
  return hosts;
}

function readFindings(value: unknown): StoredFindings | null {
  if (!isRecord(value)) return null;
  const stored = isRecord(value.by_severity) ? value.by_severity : null;
  const bySeverity = stored
    ? (Object.fromEntries(SEVERITIES.map((severity) => [severity, count(stored[severity])])) as Record<
        Severity,
        number | null
      >)
    : null;
  return {
    total: count(value.total),
    new: count(value.new),
    updated: count(value.updated),
    reopened: count(value.reopened),
    bySeverity,
  };
}

/** The summary the worker stored with the assessment, or `null` when there is none. */
export function readStoredSummary(summary: Record<string, unknown> | null): StoredSummary | null {
  if (!isRecord(summary)) return null;
  const requests = isRecord(summary.requests)
    ? { http: count(summary.requests.http), tls: count(summary.requests.tls), dns: count(summary.requests.dns) }
    : null;
  return {
    postureScore: count(summary.posture_score),
    durationMs: count(summary.duration_ms),
    ruleCatalogVersion: text(summary.rule_catalog_version),
    truncatedByDeadline: flag(summary.truncated_by_deadline),
    requests,
    findings: readFindings(summary.findings),
    components: count(summary.components),
    hosts: readHosts(summary.hosts),
  };
}

/** The hostnames of the approved scope, the primary asset first. */
export function scanHostnames(scan: Pick<ScanOut, "configuration">): string[] {
  const hostnames = isRecord(scan.configuration) ? scan.configuration.hostnames : null;
  if (!Array.isArray(hostnames)) return [];
  return hostnames.filter((hostname): hostname is string => typeof hostname === "string");
}

export function primaryHostname(scan: Pick<ScanOut, "configuration">): string | null {
  return scanHostnames(scan)[0] ?? null;
}

export interface ScanObservation {
  host: string | null;
  kind: string;
  lines: string[];
}

function readObservation(value: unknown): ScanObservation | null {
  if (!isRecord(value)) return null;
  const host = text(value.host);
  const kind = text(value.kind) ?? "record";
  const detail = isRecord(value.detail) ? value.detail : null;

  if (kind === "not_assessed" && detail) {
    const group = text(detail.check_group);
    const reason = text(detail.reason);
    const rules = Array.isArray(detail.rules) ? detail.rules.filter((rule): rule is string => typeof rule === "string") : [];
    const lines: string[] = [];
    if (group) lines.push(`${checkGroupLabels[group as keyof typeof checkGroupLabels] ?? group} could not be assessed`);
    if (reason) lines.push(`Reason: ${reason}`);
    if (rules.length > 0) lines.push(`Rules: ${rules.join(", ")}`);
    return { host, kind, lines };
  }
  if (kind === "truncated" && detail) {
    const dropped = count(detail.dropped);
    return { host, kind, lines: [dropped === null ? "Some records were dropped." : `${dropped} records were dropped.`] };
  }
  if (kind === "observation" && detail) {
    // The kind of an observation is stored inside its detail.
    const { kind: inner, ...rest } = detail;
    return { host, kind: text(inner) ?? kind, lines: evidenceLines(rest) };
  }
  return { host, kind, lines: detail ? evidenceLines(detail) : [] };
}

/** The observations and the not-assessed records, as text. */
export function readObservations(observations: unknown): ScanObservation[] {
  if (!Array.isArray(observations)) return [];
  const result: ScanObservation[] = [];
  for (const item of observations) {
    const observation = readObservation(item);
    if (observation) result.push(observation);
  }
  return result;
}
