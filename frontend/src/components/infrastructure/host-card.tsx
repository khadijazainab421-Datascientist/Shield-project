import type { ReactNode } from "react";
import Link from "next/link";
import { Badge, type BadgeTone } from "@/components/ui/badge";
import { Card, CardBody, CardHeader } from "@/components/ui/card";
import type { InfrastructureChange, InfrastructureHostOut, InfrastructureSnapshot, PortState } from "@/lib/api/types";
import { formatDate, formatDateTime } from "@/lib/format";

const portStates: Record<PortState, { label: string; tone: BadgeTone }> = {
  open: { label: "open", tone: "info" },
  closed: { label: "closed", tone: "neutral" },
  unknown: { label: "not determined", tone: "warning" },
};

const changeLabels: Record<InfrastructureChange["kind"], string> = {
  addresses: "Addresses",
  ports: "Ports",
  certificate: "Certificate",
  tls_versions: "TLS versions",
};

const OLD_TLS = new Set(["TLSv1", "TLSv1.1"]);
const tlsLabel = (version: string) => version.replace(/^TLSv(\d)$/, "TLS $1.0").replace("TLSv", "TLS ");

function Item({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="text-xs font-medium uppercase tracking-wide text-ink-faint">{label}</dt>
      <dd className="mt-1.5 text-sm text-ink">{children}</dd>
    </div>
  );
}

function Server({ snapshot }: { snapshot: InfrastructureSnapshot }) {
  const { certificate } = snapshot;
  return (
    <>
      <Item label="Addresses">
        <ul className="space-y-0.5 break-all font-mono text-xs">
          {snapshot.addresses.map((address) => (
            <li key={address}>{address}</li>
          ))}
        </ul>
      </Item>
      <Item label="Ports">
        <div className="flex flex-wrap gap-1.5">
          {snapshot.ports.map(({ port, state }) => (
            <Badge key={port} tone={portStates[state].tone}>
              {port} {portStates[state].label}
            </Badge>
          ))}
        </div>
      </Item>
      <Item label="TLS versions accepted">
        {snapshot.tls_versions.length > 0 ? (
          <div className="flex flex-wrap gap-1.5">
            {snapshot.tls_versions.map((version) => (
              <Badge key={version} tone={OLD_TLS.has(version) ? "warning" : "success"}>
                {tlsLabel(version)}
              </Badge>
            ))}
          </div>
        ) : (
          <span className="text-ink-muted">None seen</span>
        )}
        {snapshot.tls_versions_unknown.length > 0 ? (
          <p className="mt-1.5 text-xs text-ink-muted">
            Not determined: {snapshot.tls_versions_unknown.map(tlsLabel).join(", ")}
          </p>
        ) : null}
      </Item>
      <Item label="Certificate">
        {certificate ? (
          <>
            <p>Valid until {formatDate(certificate.not_after)}</p>
            <p className="mt-0.5 break-words text-xs text-ink-muted">Issued by {certificate.issuer}</p>
          </>
        ) : (
          <span className="text-ink-muted">None read</span>
        )}
      </Item>
    </>
  );
}

function Changes({ host }: { host: InfrastructureHostOut }) {
  if (!host.compared_with) return null;
  return (
    <div className="mt-5 border-t border-line pt-4">
      <p className="text-xs font-medium text-ink">Since the assessment of {formatDateTime(host.compared_with)}</p>
      {host.changes.length === 0 ? (
        <p className="mt-1 text-xs text-ink-muted">Nothing changed.</p>
      ) : (
        <ul className="mt-1.5 space-y-1 text-xs text-ink-muted">
          {host.changes.map((change) => (
            <li key={change.kind} className="break-words">
              <span className="text-ink">{changeLabels[change.kind]}: </span>
              {[
                change.removed.length > 0 ? `was ${change.removed.join(", ")}` : null,
                change.added.length > 0 ? `now ${change.added.join(", ")}` : null,
              ]
                .filter(Boolean)
                .join("; ")}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

/** One asset: the server its latest assessment saw, the technologies detected on it, and what changed. */
export function HostCard({ host }: { host: InfrastructureHostOut }) {
  return (
    <Card>
      <CardHeader
        title={
          <Link href={`/assets/${host.asset_id}`} className="transition-colors hover:text-accent-400">
            {host.hostname}
          </Link>
        }
        description={
          host.scan_id ? (
            <>
              {host.asset_name} ·{" "}
              <Link href={`/website-scans/${host.scan_id}`} className="hover:text-accent-400">
                assessed {formatDateTime(host.assessed_at)}
              </Link>
            </>
          ) : (
            `${host.asset_name} · not assessed yet`
          )
        }
      />
      <CardBody>
        {host.scan_id && !host.snapshot ? (
          <p className="mb-4 text-xs leading-relaxed text-ink-muted">
            The latest assessment has no record of the server: it ran before this page existed, or the hostname could
            not be reached. Assess the asset again to fill this in.
          </p>
        ) : null}
        {host.scan_id ? (
          <dl className="grid gap-5 sm:grid-cols-2 xl:grid-cols-3">
            {host.snapshot ? <Server snapshot={host.snapshot} /> : null}
            <Item label="Technologies">
              {host.technologies.length > 0 ? (
                <ul className="space-y-0.5">
                  {host.technologies.map((item) => (
                    <li key={`${item.category}/${item.name}`}>
                      {item.name}
                      {item.version ? ` ${item.version}` : ""}{" "}
                      <span className="text-xs text-ink-faint">{item.category}</span>
                    </li>
                  ))}
                </ul>
              ) : (
                <span className="text-ink-muted">None detected</span>
              )}
            </Item>
          </dl>
        ) : (
          <p className="text-xs leading-relaxed text-ink-muted">
            Verify the asset and assess it. What the assessment sees of the server appears here.
          </p>
        )}
        <Changes host={host} />
      </CardBody>
    </Card>
  );
}
