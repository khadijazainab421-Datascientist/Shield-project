import { act, renderHook } from "@testing-library/react";
import { beforeEach, describe, expect, it } from "vitest";
import { offsetParam, readOffset, useUrlParams } from "@/hooks/use-url-params";
import { setLocation } from "@/test/navigation-state";

beforeEach(() => {
  setLocation("/vulnerabilities?severity=high&offset=20");
});

describe("useUrlParams", () => {
  it("reads the query of the address bar", () => {
    const { result } = renderHook(() => useUrlParams());

    expect(result.current.params.get("severity")).toBe("high");
    expect(result.current.params.get("missing")).toBeNull();
  });

  it("replaces the named parameters and removes the ones set to null or empty", () => {
    const { result } = renderHook(() => useUrlParams());

    act(() => result.current.setParams({ severity: null, triage_status: "open", offset: null }));

    expect(window.location.search).toBe("?triage_status=open");
    expect(result.current.params.get("triage_status")).toBe("open");
    expect(result.current.params.get("severity")).toBeNull();
  });

  it("keeps the other parameters, and the path, when one changes", () => {
    const { result } = renderHook(() => useUrlParams());

    act(() => result.current.setParams({ offset: "40" }));

    expect(window.location.pathname).toBe("/vulnerabilities");
    expect(window.location.search).toBe("?severity=high&offset=40");
  });

  it("keeps both changes when two are made in a row", () => {
    const { result } = renderHook(() => useUrlParams());

    act(() => {
      result.current.setParams({ severity: "low" });
      result.current.setParams({ offset: null });
    });

    expect(window.location.search).toBe("?severity=low");
  });

  it("builds the address of the page with other parameters", () => {
    const { result } = renderHook(() => useUrlParams());

    expect(result.current.hrefWith({ offset: "40" })).toBe("/vulnerabilities?severity=high&offset=40");
    expect(result.current.hrefWith({ severity: null, offset: null })).toBe("/vulnerabilities");
    // Building an address does not change the page.
    expect(window.location.search).toBe("?severity=high&offset=20");
  });
});

describe("readOffset", () => {
  it("reads a page boundary", () => {
    expect(readOffset(new URLSearchParams(""), 20)).toBe(0);
    expect(readOffset(new URLSearchParams("offset=40"), 20)).toBe(40);
  });

  it("reads a value the API would refuse as the nearest boundary at or below it", () => {
    expect(readOffset(new URLSearchParams("offset=-5"), 20)).toBe(0);
    expect(readOffset(new URLSearchParams("offset=abc"), 20)).toBe(0);
    expect(readOffset(new URLSearchParams("offset=1.5"), 20)).toBe(0);
    expect(readOffset(new URLSearchParams("offset=33"), 20)).toBe(20);
  });

  it("writes the offset of a link, and nothing for the first page", () => {
    expect(offsetParam(0)).toBeNull();
    expect(offsetParam(40)).toBe("40");
  });
});
