import { apiRequest } from "./client";
import type { MemberOut, OrganizationOut, Page, UpdateOrganizationRequest } from "./types";

export const organizationsApi = {
  current: (signal?: AbortSignal) =>
    apiRequest<OrganizationOut>("/api/v1/organizations/current", { signal }),
  update: (payload: UpdateOrganizationRequest) =>
    apiRequest<OrganizationOut>("/api/v1/organizations/current", { method: "PATCH", body: payload }),
  members: (params: { limit?: number; offset?: number } = {}, signal?: AbortSignal) =>
    apiRequest<Page<MemberOut>>("/api/v1/organizations/current/members", { query: params, signal }),
};
