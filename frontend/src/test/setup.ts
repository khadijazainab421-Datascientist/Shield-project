import "@testing-library/jest-dom/vitest";
import { cleanup } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, vi } from "vitest";
import { notifyNavigation } from "./navigation-state";

// Testing Library registers its automatic cleanup only when the test
// framework exposes globals; this project imports `afterEach` explicitly.
afterEach(() => cleanup());

// Browser APIs jsdom does not implement, which the components touch.
if (!window.matchMedia) {
  window.matchMedia = ((query: string) => ({
    matches: false,
    media: query,
    onchange: null,
    addEventListener: () => undefined,
    removeEventListener: () => undefined,
    addListener: () => undefined,
    removeListener: () => undefined,
    dispatchEvent: () => false,
  })) as typeof window.matchMedia;
}

class NoopObserver {
  observe(): void {}
  unobserve(): void {}
  disconnect(): void {}
  takeRecords(): never[] {
    return [];
  }
}

if (!("IntersectionObserver" in window)) {
  Object.defineProperty(window, "IntersectionObserver", { writable: true, value: NoopObserver });
}
if (!("ResizeObserver" in window)) {
  Object.defineProperty(window, "ResizeObserver", { writable: true, value: NoopObserver });
}

// The History API is the router's source of truth in the tests, as it is for
// the filters of the application: every change notifies the navigation hooks.
for (const method of ["pushState", "replaceState"] as const) {
  const original = window.history[method].bind(window.history);
  window.history[method] = (data: unknown, unused: string, url?: string | URL | null) => {
    original(data, unused, url);
    notifyNavigation();
  };
}

// jsdom has no App Router: a link is an anchor, and the navigation hooks read
// the address bar (see `navigation-state.ts`).
vi.mock("next/link", async () => {
  const { createElement } = await import("react");
  return {
    default: ({ href, children, ...rest }: { href: string; children?: ReactNode } & Record<string, unknown>) =>
      createElement("a", { href, ...rest }, children),
  };
});

vi.mock("next/navigation", async () => {
  const { useSyncExternalStore } = await import("react");
  const state = await import("./navigation-state");
  return {
    useRouter: () => state.router,
    usePathname: () => useSyncExternalStore(state.subscribe, state.pathname, state.serverPathname),
    useSearchParams: () => useSyncExternalStore(state.subscribe, state.searchParams, state.serverSearchParams),
  };
});

// The session and the toasts are set per test (see `session-state.ts`).
vi.mock("@/components/providers/session-provider", async () => {
  const { session } = await import("./session-state");
  return { useSession: () => session };
});

vi.mock("@/components/providers/toast-provider", async () => {
  const { toastCalls } = await import("./session-state");
  return {
    useToast: () => ({
      push: (toast: unknown) => {
        toastCalls.push(toast as (typeof toastCalls)[number]);
      },
      dismiss: () => undefined,
    }),
  };
});
