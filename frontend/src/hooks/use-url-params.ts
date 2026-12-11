"use client";

import { useCallback } from "react";
import { usePathname, useSearchParams } from "next/navigation";

/** The part of a URL that reads a query; `URLSearchParams` and the router's reader both fit. */
export interface QueryReader {
  get(name: string): string | null;
  toString(): string;
}

export interface UrlParams {
  /** The query of the current page. */
  params: QueryReader;
  /**
   * Replaces the named parameters in the URL: a value of `null` or `""`
   * removes the parameter, and the others keep their value. The current
   * history entry is replaced, so a filter change does not fill the back
   * button with every intermediate state.
   */
  setParams: (changes: Record<string, string | null>) => void;
  /** The address of the current page with the named parameters replaced. */
  hrefWith: (changes: Record<string, string | null>) => string;
}

function apply(params: QueryReader, changes: Record<string, string | null>): URLSearchParams {
  const next = new URLSearchParams(params.toString());
  for (const [key, value] of Object.entries(changes)) {
    if (value === null || value === "") next.delete(key);
    else next.set(key, value);
  }
  return next;
}

/**
 * The filters of a page live in its URL: they survive a reload, and the
 * address can be shared. `useSearchParams` reads them, and the native History
 * API writes them, which the router picks up without a request to the server.
 *
 * A component that uses this hook must be inside a `Suspense` boundary when
 * its route is prerendered.
 */
export function useUrlParams(): UrlParams {
  const pathname = usePathname();
  const searchParams = useSearchParams();

  const setParams = useCallback(
    (changes: Record<string, string | null>) => {
      // The address is read from `window.location`, which `replaceState` keeps
      // current at once, so two changes in a row never lose the first.
      const query = apply(new URLSearchParams(window.location.search), changes).toString();
      window.history.replaceState(null, "", query ? `${pathname}?${query}` : pathname);
    },
    [pathname],
  );

  const hrefWith = useCallback(
    (changes: Record<string, string | null>) => {
      const query = apply(searchParams, changes).toString();
      return query ? `${pathname}?${query}` : pathname;
    },
    [pathname, searchParams],
  );

  return { params: searchParams, setParams, hrefWith };
}

/**
 * The `offset` parameter as a page boundary. A value that is not a whole
 * number, or is below zero, or is not a multiple of `pageSize`, reads as the
 * nearest boundary at or below it, so a hand-edited link cannot make the API
 * refuse the request.
 */
export function readOffset(params: QueryReader, pageSize: number): number {
  const raw = params.get("offset");
  if (!raw) return 0;
  const value = Number(raw);
  if (!Number.isInteger(value) || value <= 0) return 0;
  return Math.floor(value / pageSize) * pageSize;
}

/** The `offset` parameter as text for a link. */
export function offsetParam(offset: number): string | null {
  return offset > 0 ? String(offset) : null;
}
