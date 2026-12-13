import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError, apiRequest, setCsrfToken, setUnauthorizedHandler } from "@/lib/api/client";
import { errorResponse, jsonResponse, mockApi, requests } from "@/test/api-mock";

afterEach(() => {
  setCsrfToken(null);
  setUnauthorizedHandler(null);
  document.cookie = "cybershield_csrf=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/";
});

describe("the API client", () => {
  it("calls the path on this origin and returns the parsed body", async () => {
    mockApi(() => jsonResponse({ id: "abc" }));

    await expect(apiRequest<{ id: string }>("/api/v1/assets/abc")).resolves.toEqual({ id: "abc" });
    expect(requests[0].url.toString()).toBe(`${window.location.origin}/api/v1/assets/abc`);
    expect(requests[0].method).toBe("GET");
    expect(requests[0].headers.Accept).toBe("application/json");
  });

  it("puts only the values that are set in the query", async () => {
    mockApi(() => jsonResponse([]));

    await apiRequest("/api/v1/findings", {
      query: { severity: "high", triage_status: "", asset_id: undefined, detected_in_latest: false, limit: 20, offset: 0 },
    });

    expect(requests[0].query).toEqual({ severity: "high", detected_in_latest: "false", limit: "20", offset: "0" });
  });

  it("sends a JSON body and the CSRF token of the cookie on a write", async () => {
    document.cookie = "cybershield_csrf=cookie-token; path=/";
    mockApi(() => jsonResponse({ id: "abc" }, 201));

    await apiRequest("/api/v1/assets", { method: "POST", body: { hostname: "app.example.com" } });

    expect(requests[0].method).toBe("POST");
    expect(requests[0].body).toEqual({ hostname: "app.example.com" });
    expect(requests[0].headers["Content-Type"]).toBe("application/json");
    expect(requests[0].headers["X-CSRF-Token"]).toBe("cookie-token");
  });

  it("falls back to the token of the session when the cookie is not readable", async () => {
    setCsrfToken("session-token");
    mockApi(() => jsonResponse({}));

    await apiRequest("/api/v1/assets/abc", { method: "PATCH", body: { name: "New" } });

    expect(requests[0].headers["X-CSRF-Token"]).toBe("session-token");
  });

  it("sends no CSRF token on a read", async () => {
    setCsrfToken("session-token");
    mockApi(() => jsonResponse({}));

    await apiRequest("/api/v1/assets");

    expect(requests[0].headers["X-CSRF-Token"]).toBeUndefined();
  });

  it("turns the error envelope into an ApiError with its code, message, details and request id", async () => {
    mockApi(() =>
      jsonResponse(
        {
          error: {
            code: "validation_error",
            message: "The request could not be validated.",
            details: { errors: [{ location: ["body", "hostname"], message: "Enter a valid hostname." }] },
            request_id: "req-1",
          },
        },
        422,
      ),
    );

    const error = await apiRequest("/api/v1/assets", { method: "POST", body: {} }).catch((cause: unknown) => cause);

    expect(error).toBeInstanceOf(ApiError);
    expect(error).toMatchObject({
      status: 422,
      code: "validation_error",
      message: "The request could not be validated.",
      requestId: "req-1",
    });
    expect((error as ApiError).fieldErrors()).toEqual({ hostname: "Enter a valid hostname." });
  });

  it("gives an error without an envelope a message for its status", async () => {
    mockApi(() => new Response("<html>Bad Gateway</html>", { status: 502 }));

    const error = await apiRequest("/api/v1/assets").catch((cause: unknown) => cause);

    expect(error).toBeInstanceOf(ApiError);
    expect(error).toMatchObject({ status: 502, code: "http_error", message: "The API reported an error." });
  });

  it("has no field errors when the API names none", async () => {
    mockApi(() => errorResponse(409, "scan_already_active", "An assessment is already running."));

    const error = (await apiRequest("/api/v1/scans", { method: "POST", body: {} }).catch(
      (cause: unknown) => cause,
    )) as ApiError;

    expect(error.details).toBeNull();
    expect(error.fieldErrors()).toEqual({});
  });

  it("calls the unauthorized handler when the session has ended", async () => {
    const handler = vi.fn();
    setUnauthorizedHandler(handler);
    mockApi(() => errorResponse(401, "unauthorized", "Authentication is required."));

    await expect(apiRequest("/api/v1/assets")).rejects.toBeInstanceOf(ApiError);
    expect(handler).toHaveBeenCalledTimes(1);
  });

  it("does not call the unauthorized handler for a rejected sign-in", async () => {
    const handler = vi.fn();
    setUnauthorizedHandler(handler);
    mockApi(() => errorResponse(401, "invalid_credentials", "The email or password is wrong."));

    await expect(apiRequest("/api/v1/auth/login", { method: "POST", body: {} })).rejects.toBeInstanceOf(ApiError);
    expect(handler).not.toHaveBeenCalled();
  });

  it("reports an unreachable API as a network error", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        throw new TypeError("Failed to fetch");
      }),
    );

    const error = await apiRequest("/api/v1/assets").catch((cause: unknown) => cause);

    expect(error).toBeInstanceOf(ApiError);
    expect(error).toMatchObject({ status: 0, code: "network_error", message: "The API could not be reached." });
  });
});

describe("the API client and an aborted request", () => {
  beforeEach(() => {
    mockApi(() => jsonResponse({}));
  });

  it("passes the abort signal on and lets an aborted request fail", async () => {
    const controller = new AbortController();
    controller.abort();

    await expect(apiRequest("/api/v1/assets", { signal: controller.signal })).rejects.toMatchObject({
      name: "AbortError",
    });
  });
});
