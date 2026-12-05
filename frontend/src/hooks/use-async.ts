"use client";

import { useCallback, useEffect, useRef, useState } from "react";

export type AsyncStatus = "idle" | "loading" | "success" | "error";

export interface AsyncState<T> {
  status: AsyncStatus;
  data: T | null;
  error: unknown;
}

/**
 * Runs `task` whenever `deps` change and keeps its result.
 *
 * The loading state is derived from the request key instead of being written
 * in the effect, so an outdated answer can never replace a newer one.
 */
export function useAsync<T>(
  task: (signal: AbortSignal) => Promise<T>,
  deps: readonly unknown[],
  enabled = true,
): AsyncState<T> & { reload: () => void } {
  const taskRef = useRef(task);
  const [nonce, setNonce] = useState(0);
  const key = `${JSON.stringify(deps)}|${nonce}|${enabled}`;
  const [result, setResult] = useState<{ key: string; data: T | null; error: unknown } | null>(null);

  useEffect(() => {
    taskRef.current = task;
  });

  useEffect(() => {
    if (!enabled) return;
    const controller = new AbortController();
    taskRef.current(controller.signal).then(
      (data) => {
        if (!controller.signal.aborted) setResult({ key, data, error: null });
      },
      (error: unknown) => {
        if (!controller.signal.aborted) setResult({ key, data: null, error });
      },
    );
    return () => controller.abort();
  }, [key, enabled]);

  const reload = useCallback(() => setNonce((value) => value + 1), []);

  if (!enabled) return { status: "idle", data: null, error: null, reload };
  if (result?.key !== key) return { status: "loading", data: null, error: null, reload };
  if (result.error) return { status: "error", data: null, error: result.error, reload };
  return { status: "success", data: result.data, error: null, reload };
}
