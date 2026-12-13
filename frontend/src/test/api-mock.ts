import { vi } from "vitest";

/** One request the application made through `fetch`. */
export interface RecordedRequest {
  method: string;
  url: URL;
  path: string;
  query: Record<string, string>;
  body: unknown;
  headers: Record<string, string>;
}

/** Every request of the current test, in order. */
export const requests: RecordedRequest[] = [];

export function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

export function errorResponse(
  status: number,
  code: string,
  message: string,
  details?: Record<string, unknown>,
): Response {
  return jsonResponse({ error: { code, message, ...(details ? { details } : {}) } }, status);
}

export type ApiHandler = (request: RecordedRequest) => Response | undefined;

/**
 * Answers the application's requests with `handler`, without a server. A
 * request the handler does not answer gets a 404, which the tests see as an
 * unexpected call. The real API client runs, so the URL, the query, the body
 * and the headers are the ones the application would send.
 */
export function mockApi(handler: ApiHandler): void {
  requests.length = 0;
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(typeof input === "string" ? input : input.toString());
      const request: RecordedRequest = {
        method: init?.method ?? "GET",
        url,
        path: url.pathname,
        query: Object.fromEntries(url.searchParams.entries()),
        body: typeof init?.body === "string" ? (JSON.parse(init.body) as unknown) : undefined,
        headers: { ...((init?.headers ?? {}) as Record<string, string>) },
      };
      requests.push(request);
      if (init?.signal?.aborted) throw new DOMException("The operation was aborted.", "AbortError");
      return (
        handler(request) ??
        errorResponse(404, "not_found", `No mock answers ${request.method} ${url.pathname}`)
      );
    }),
  );
}

/** The requests made to one path, in order. */
export function requestsTo(path: string, method = "GET"): RecordedRequest[] {
  return requests.filter((request) => request.path === path && request.method === method);
}

/** A handler that answers one path with one body and leaves the others unanswered. */
export function route(path: string, body: unknown, method = "GET") {
  return (request: RecordedRequest): Response | undefined =>
    request.path === path && request.method === method ? jsonResponse(body) : undefined;
}
