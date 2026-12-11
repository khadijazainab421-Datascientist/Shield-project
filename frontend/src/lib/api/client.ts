import type { ApiErrorEnvelope } from "./types";

const CSRF_COOKIE = "cybershield_csrf";

/** An error answer from the API, or a failure to reach it (`status` 0). */
export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details: Record<string, unknown> | null;
  readonly requestId: string | null;

  constructor(status: number, payload: unknown) {
    const envelope = (payload as ApiErrorEnvelope | null | undefined)?.error;
    super(envelope?.message ?? defaultMessage(status));
    this.name = "ApiError";
    this.status = status;
    this.code = envelope?.code ?? (status === 0 ? "network_error" : "http_error");
    this.details = envelope?.details ?? null;
    this.requestId = envelope?.request_id ?? null;
  }

  get isUnauthorized(): boolean {
    return this.status === 401;
  }

  get isForbidden(): boolean {
    return this.status === 403;
  }

  /** Field name to message, for the API's validation answers. */
  fieldErrors(): Record<string, string> {
    const errors = this.details?.errors;
    if (!Array.isArray(errors)) return {};
    const result: Record<string, string> = {};
    for (const entry of errors) {
      if (entry && typeof entry === "object") {
        const location = (entry as { location?: unknown }).location;
        const message = (entry as { message?: unknown }).message;
        const field = Array.isArray(location) ? location[location.length - 1] : undefined;
        if (typeof field === "string" && typeof message === "string") result[field] = message;
      }
    }
    return result;
  }
}

function defaultMessage(status: number): string {
  if (status === 0) return "The API could not be reached.";
  if (status === 401) return "Your session has ended. Sign in again.";
  if (status === 403) return "You do not have permission to do that.";
  if (status === 404) return "That item no longer exists.";
  if (status === 429) return "Too many requests. Try again shortly.";
  if (status >= 500) return "The API reported an error.";
  return "The request could not be completed.";
}

let csrfToken: string | null = null;

/** The token returned by `/auth/me`, `/auth/login` and `/auth/register`. */
export function setCsrfToken(token: string | null): void {
  csrfToken = token;
}

type UnauthorizedHandler = () => void;
let unauthorizedHandler: UnauthorizedHandler | null = null;

/** Called when the API answers 401 to a request other than sign-in. */
export function setUnauthorizedHandler(handler: UnauthorizedHandler | null): void {
  unauthorizedHandler = handler;
}

function readCsrfCookie(): string | null {
  if (typeof document === "undefined") return null;
  const match = document.cookie.match(/(?:^|;\s*)cybershield_csrf=([^;]*)/);
  return match ? decodeURIComponent(match[1]) : null;
}

export type QueryValue = string | number | boolean | null | undefined;

export interface RequestOptions {
  method?: "GET" | "POST" | "PATCH" | "PUT" | "DELETE";
  body?: unknown;
  query?: Record<string, QueryValue>;
  signal?: AbortSignal;
}

/**
 * Calls the API through this origin. The development server rewrites
 * `/api/*` and `/health/*` to the backend, so the request is same-origin and
 * the session cookie is sent.
 */
export async function apiRequest<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const { method = "GET", body, query, signal } = options;
  const url = new URL(path, window.location.origin);
  for (const [key, value] of Object.entries(query ?? {})) {
    if (value !== undefined && value !== null && value !== "") url.searchParams.set(key, String(value));
  }

  const headers: Record<string, string> = { Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (method !== "GET") {
    const token = readCsrfCookie() ?? csrfToken;
    if (token) headers["X-CSRF-Token"] = token;
  }

  let response: Response;
  try {
    response = await fetch(url.toString(), {
      method,
      headers,
      credentials: "include",
      cache: "no-store",
      body: body === undefined ? undefined : JSON.stringify(body),
      signal,
    });
  } catch (cause) {
    if (cause instanceof DOMException && cause.name === "AbortError") throw cause;
    throw new ApiError(0, null);
  }

  const text = await response.text();
  const payload: unknown = text ? parseJson(text) : null;
  if (!response.ok) {
    if (response.status === 401 && unauthorizedHandler && !isSignIn(path)) unauthorizedHandler();
    throw new ApiError(response.status, payload);
  }
  return payload as T;
}

export interface BlobResponse {
  blob: Blob;
  /** The name the API's `Content-Disposition` gives the file, when it names one. */
  filename: string | null;
}

/**
 * Calls the API for a file. The answer is returned as a blob, so that an
 * error answer (JSON) is reported like any other API error instead of being
 * opened in a tab.
 */
export async function apiBlob(path: string, signal?: AbortSignal): Promise<BlobResponse> {
  const url = new URL(path, window.location.origin);
  let response: Response;
  try {
    response = await fetch(url.toString(), {
      method: "GET",
      headers: { Accept: "application/pdf, application/json" },
      credentials: "include",
      cache: "no-store",
      signal,
    });
  } catch (cause) {
    if (cause instanceof DOMException && cause.name === "AbortError") throw cause;
    throw new ApiError(0, null);
  }

  if (!response.ok) {
    const text = await response.text();
    const payload: unknown = text ? parseJson(text) : null;
    if (response.status === 401 && unauthorizedHandler && !isSignIn(path)) unauthorizedHandler();
    throw new ApiError(response.status, payload);
  }
  return { blob: await response.blob(), filename: filenameOf(response.headers.get("Content-Disposition")) };
}

/** The quoted file name of a `Content-Disposition` header. */
function filenameOf(header: string | null): string | null {
  const match = header?.match(/filename="([^"]+)"/i);
  return match ? match[1] : null;
}

function parseJson(text: string): unknown {
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return null;
  }
}

/** A rejected sign-in is not an expired session. */
function isSignIn(path: string): boolean {
  return path === "/api/v1/auth/login";
}

export { CSRF_COOKIE };
