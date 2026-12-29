import { apiRequest } from "./client";
import type {
  DeleteOrganizationRequest,
  MemberOut,
  MessageOut,
  OrganizationOut,
  Page,
  UpdateOrganizationRequest,
} from "./types";

export const organizationsApi = {
  current: (signal?: AbortSignal) =>
    apiRequest<OrganizationOut>("/api/v1/organizations/current", { signal }),
  update: (payload: UpdateOrganizationRequest) =>
    apiRequest<OrganizationOut>("/api/v1/organizations/current", { method: "PATCH", body: payload }),
  /** Requests deletion. Every session of the organization, this one included, ends at once. */
  requestDeletion: (payload: DeleteOrganizationRequest) =>
    apiRequest<MessageOut>("/api/v1/organizations/current", { method: "DELETE", body: payload }),
  members: (params: { limit?: number; offset?: number } = {}, signal?: AbortSignal) =>
    apiRequest<Page<MemberOut>>("/api/v1/organizations/current/members", { query: params, signal }),
};
