import { apiRequest } from "./client";
import type {
  AssetComponentOut,
  AssetOut,
  AssetType,
  ChallengeOut,
  CreateAssetRequest,
  MessageOut,
  Page,
  UpdateAssetRequest,
  VerificationAttemptOut,
  VerificationMethod,
  VerificationOut,
  VerificationStatus,
} from "./types";

export interface AssetListParams {
  type?: AssetType | "";
  status?: VerificationStatus | "";
  search?: string;
  limit?: number;
  offset?: number;
  signal?: AbortSignal;
}

export const assetsApi = {
  list: ({ signal, ...params }: AssetListParams) =>
    apiRequest<Page<AssetOut>>("/api/v1/assets", { query: params, signal }),
  create: (payload: CreateAssetRequest) =>
    apiRequest<AssetOut>("/api/v1/assets", { method: "POST", body: payload }),
  get: (assetId: string, signal?: AbortSignal) =>
    apiRequest<AssetOut>(`/api/v1/assets/${assetId}`, { signal }),
  update: (assetId: string, payload: UpdateAssetRequest) =>
    apiRequest<AssetOut>(`/api/v1/assets/${assetId}`, { method: "PATCH", body: payload }),
  remove: (assetId: string) =>
    apiRequest<MessageOut>(`/api/v1/assets/${assetId}`, { method: "DELETE" }),
  issueChallenge: (assetId: string, method: VerificationMethod) =>
    apiRequest<ChallengeOut>(`/api/v1/assets/${assetId}/verify/challenge`, {
      method: "POST",
      body: { method },
    }),
  verify: (assetId: string, verificationId: string) =>
    apiRequest<VerificationAttemptOut>(`/api/v1/assets/${assetId}/verify`, {
      method: "POST",
      body: { verification_id: verificationId },
    }),
  verifications: (assetId: string, params: { limit?: number; offset?: number } = {}, signal?: AbortSignal) =>
    apiRequest<Page<VerificationOut>>(`/api/v1/assets/${assetId}/verifications`, { query: params, signal }),
  /** The technologies detected on the asset (WP6); informational, never findings. */
  components: (
    assetId: string,
    params: { current?: boolean; limit?: number; offset?: number } = {},
    signal?: AbortSignal,
  ) =>
    apiRequest<Page<AssetComponentOut>>(`/api/v1/assets/${assetId}/components`, { query: params, signal }),
};
