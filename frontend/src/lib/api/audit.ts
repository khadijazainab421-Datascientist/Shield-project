import { apiRequest } from "./client";
import type { AuditLogOut, Page } from "./types";

export type AuditLogParams = {
  action?: string;
  actor_user_id?: string;
  /** ISO times with an offset; `created_from` is inclusive, `created_to` is not. */
  created_from?: string;
  created_to?: string;
  limit?: number;
  offset?: number;
};

/** The organization's audit log. The API has no route that writes it. */
export const auditApi = {
  list: (params: AuditLogParams = {}, signal?: AbortSignal) =>
    apiRequest<Page<AuditLogOut>>("/api/v1/audit-logs", { query: params, signal }),
};
