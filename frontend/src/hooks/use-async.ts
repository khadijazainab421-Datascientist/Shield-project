"use client";

import { useCallback, useEffect, useRef, useState } from "react";

export type AsyncStatus = "idle" | "loading" | "success" | "error";

export interface AsyncState<T> {
  status: AsyncStatus;
  data: T | null;
  error: unknown;
  /** True while a reload is in flight and the previous data is still shown. */
  refreshing: boolean;
}

export interface AsyncOptions {
  /**
   * Keep the last successful data on screen while the same request is
   * reloaded, instead of going back to `loading`. A change of `deps` still
   * starts from `loading`, because the data would belong to another request.
   */
  keepPreviousData?: boolean;
}

/**
 * Runs `task` whenever `deps` change and keeps its result.
 *
 * The loading state is derived from the request key instead of being written
 * in the effect, so an outdated answer can never replace a newer one.
 *
 * `reload` starts the request again and returns a promise that resolves when
 * the new answer has arrived (or failed). An aborted request resolves nothing:
 * the promise then waits for the answer that replaced it.
 */
export function useAsync<T>(
  task: (signal: AbortSignal) => Promise<T>,
  deps: readonly unknown[],
  enabled = true,
  options: AsyncOptions = {},
): AsyncState<T> & { reload: () => Promise<void> } {
  const { keepPreviousData = false } = options;
  const taskRef = useRef(task);
  const [nonce, setNonce] = useState(0);
  // Resolvers of the reloads that wait for the next answer.
  const waiting = useRef<Array<() => void>>([]);
  const depsKey = JSON.stringify(deps);
  const key = `${depsKey}|${nonce}|${enabled}`;
  const [result, setResult] = useState<{ key: string; data: T | null; error: unknown } | null>(null);

  const settle = useCallback(() => {
    const resolvers = waiting.current;
    waiting.current = [];
    for (const resolve of resolvers) resolve();
  }, []);

  useEffect(() => {
    taskRef.current = task;
  });

  useEffect(() => {
    if (!enabled) return;
    const controller = new AbortController();
    taskRef.current(controller.signal).then(
      (data) => {
        if (controller.signal.aborted) return;
        setResult({ key, data, error: null });
        settle();
      },
      (error: unknown) => {
        if (controller.signal.aborted) return;
        setResult({ key, data: null, error });
        settle();
      },
    );
    return () => controller.abort();
  }, [key, enabled, settle]);

  const reload = useCallback(() => {
    const settled = new Promise<void>((resolve) => waiting.current.push(resolve));
    setNonce((value) => value + 1);
    return settled;
  }, []);

  if (!enabled) return { status: "idle", data: null, error: null, refreshing: false, reload };
  if (result?.key !== key) {
    // A reload of the same request keeps its data; a new request does not.
    const sameRequest = result !== null && result.key.startsWith(`${depsKey}|`);
    if (keepPreviousData && sameRequest && !result.error) {
      return { status: "success", data: result.data, error: null, refreshing: true, reload };
    }
    return { status: "loading", data: null, error: null, refreshing: false, reload };
  }
  if (result.error) return { status: "error", data: null, error: result.error, refreshing: false, reload };
  return { status: "success", data: result.data, error: null, refreshing: false, reload };
}
