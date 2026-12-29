import { apiRequest } from "./client";
import type { NotificationOut, NotificationPage, NotificationsReadOut } from "./types";

const PATH = "/api/v1/notifications";

/** The signed-in user's own notifications. */
export const notificationsApi = {
  list: (params: { limit?: number; offset?: number; unread?: boolean } = {}, signal?: AbortSignal) =>
    apiRequest<NotificationPage>(PATH, { query: params, signal }),
  read: (id: string) => apiRequest<NotificationOut>(`${PATH}/${id}/read`, { method: "POST" }),
  readAll: () => apiRequest<NotificationsReadOut>(`${PATH}/read-all`, { method: "POST" }),
};
