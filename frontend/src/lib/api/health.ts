import { apiRequest } from "./client";

export interface HealthLive {
  status: string;
}

export interface HealthReady {
  status: string;
  checks: { database: string; redis: string };
}

export const healthApi = {
  live: (signal?: AbortSignal) => apiRequest<HealthLive>("/health/live", { signal }),
  ready: (signal?: AbortSignal) => apiRequest<HealthReady>("/health/ready", { signal }),
};
