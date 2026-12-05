import { apiRequest } from "./client";
import type { MeOut, MessageOut, SessionListOut } from "./types";

export interface RegisterPayload {
  email: string;
  password: string;
  full_name: string;
  organization_name: string;
}

export const authApi = {
  me: (signal?: AbortSignal) => apiRequest<MeOut>("/api/v1/auth/me", { signal }),
  login: (email: string, password: string) =>
    apiRequest<MeOut>("/api/v1/auth/login", { method: "POST", body: { email, password } }),
  register: (payload: RegisterPayload) =>
    apiRequest<MeOut>("/api/v1/auth/register", { method: "POST", body: payload }),
  logout: () => apiRequest<MessageOut>("/api/v1/auth/logout", { method: "POST" }),
  updateProfile: (fullName: string) =>
    apiRequest<MeOut>("/api/v1/auth/me", { method: "PATCH", body: { full_name: fullName } }),
  changePassword: (currentPassword: string, newPassword: string) =>
    apiRequest<MessageOut>("/api/v1/auth/change-password", {
      method: "POST",
      body: { current_password: currentPassword, new_password: newPassword },
    }),
  sessions: (signal?: AbortSignal) => apiRequest<SessionListOut>("/api/v1/auth/sessions", { signal }),
  revokeSession: (sessionId: string) =>
    apiRequest<MessageOut>(`/api/v1/auth/sessions/${sessionId}`, { method: "DELETE" }),
  forgotPassword: (email: string) =>
    apiRequest<MessageOut>("/api/v1/auth/forgot-password", { method: "POST", body: { email } }),
  resetPassword: (token: string, newPassword: string) =>
    apiRequest<MessageOut>("/api/v1/auth/reset-password", {
      method: "POST",
      body: { token, new_password: newPassword },
    }),
  verifyEmail: (token: string) =>
    apiRequest<MessageOut>("/api/v1/auth/verify-email", { method: "POST", body: { token } }),
  resendVerification: (email: string) =>
    apiRequest<MessageOut>("/api/v1/auth/resend-verification", { method: "POST", body: { email } }),
};
