import { vi } from "vitest";

/**
 * The little of the App Router the tests need: the address bar, and hooks
 * that follow it. jsdom has no router, so `usePathname` and `useSearchParams`
 * read `window.location` and re-render when the History API changes it, the
 * way the real hooks do after `pushState` and `replaceState`.
 */

type Listener = () => void;
const listeners = new Set<Listener>();

export function notifyNavigation(): void {
  for (const listener of listeners) listener();
}

export function subscribe(listener: Listener): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

export function pathname(): string {
  return window.location.pathname;
}

export function serverPathname(): string {
  return "/";
}

let cachedSearch = "";
let cachedParams = new URLSearchParams();

/** The query of the address bar; the same object until the query changes. */
export function searchParams(): URLSearchParams {
  const search = window.location.search;
  if (search !== cachedSearch) {
    cachedSearch = search;
    cachedParams = new URLSearchParams(search);
  }
  return cachedParams;
}

export function serverSearchParams(): URLSearchParams {
  return new URLSearchParams();
}

export const router = {
  push: vi.fn(),
  replace: vi.fn(),
  back: vi.fn(),
  forward: vi.fn(),
  refresh: vi.fn(),
  prefetch: vi.fn(),
};

/** Puts the address bar where the test starts. */
export function setLocation(path: string): void {
  window.history.replaceState(null, "", path);
  // No query is empty, so the cache is invalidated with a value it cannot equal.
  cachedSearch = "\u0000";
}
