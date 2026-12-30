import { apiRequest } from "./client";
import type { InfrastructureHostOut, Page } from "./types";

/** The servers behind the assets, as the assessments saw them (`/api/v1/infrastructure`). */
export const infrastructureApi = {
  list: (params: { limit?: number; offset?: number } = {}, signal?: AbortSignal) =>
    apiRequest<Page<InfrastructureHostOut>>("/api/v1/infrastructure", { query: params, signal }),
};
