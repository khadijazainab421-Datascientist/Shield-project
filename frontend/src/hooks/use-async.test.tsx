import { act, renderHook, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { useAsync } from "@/hooks/use-async";

const deferred = <T,>() => {
  let resolve!: (value: T) => void;
  let reject!: (reason: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
};

describe("useAsync", () => {
  it("starts in loading and holds the result", async () => {
    const task = vi.fn(async () => "value");
    const { result } = renderHook(() => useAsync(task, []));

    expect(result.current.status).toBe("loading");
    expect(result.current.data).toBeNull();
    await waitFor(() => expect(result.current.status).toBe("success"));
    expect(result.current.data).toBe("value");
    expect(result.current.error).toBeNull();
    expect(task).toHaveBeenCalledTimes(1);
  });

  it("holds the error of a failed request", async () => {
    const failure = new Error("boom");
    const { result } = renderHook(() => useAsync(async () => Promise.reject(failure), []));

    await waitFor(() => expect(result.current.status).toBe("error"));
    expect(result.current.error).toBe(failure);
    expect(result.current.data).toBeNull();
  });

  it("is idle and calls nothing while it is disabled", () => {
    const task = vi.fn(async () => "value");
    const { result } = renderHook(() => useAsync(task, [], false));

    expect(result.current.status).toBe("idle");
    expect(task).not.toHaveBeenCalled();
  });

  it("runs again when the dependencies change, and shows loading for the new request", async () => {
    const task = vi.fn(async (_signal: AbortSignal, id: number) => `value ${id}`);
    const { result, rerender } = renderHook(({ id }) => useAsync((signal) => task(signal, id), [id]), {
      initialProps: { id: 1 },
    });

    await waitFor(() => expect(result.current.data).toBe("value 1"));
    rerender({ id: 2 });
    expect(result.current.status).toBe("loading");
    await waitFor(() => expect(result.current.data).toBe("value 2"));
    expect(task).toHaveBeenCalledTimes(2);
  });

  it("keeps the data on screen while the same request is reloaded, when asked to", async () => {
    const first = deferred<string>();
    const second = deferred<string>();
    let call = 0;
    const { result } = renderHook(() =>
      useAsync(
        () => {
          call += 1;
          return call === 1 ? first.promise : second.promise;
        },
        [],
        true,
        { keepPreviousData: true },
      ),
    );

    await act(async () => {
      first.resolve("first");
    });
    expect(result.current.data).toBe("first");

    let settled = false;
    act(() => {
      void result.current.reload().then(() => {
        settled = true;
      });
    });
    expect(result.current).toMatchObject({ status: "success", data: "first", refreshing: true });

    await act(async () => {
      second.resolve("second");
    });
    expect(result.current).toMatchObject({ status: "success", data: "second", refreshing: false });
    await waitFor(() => expect(settled).toBe(true));
  });

  it("goes back to loading on a reload when the data is not kept", async () => {
    const first = deferred<string>();
    const second = deferred<string>();
    let call = 0;
    const { result } = renderHook(() =>
      useAsync(() => {
        call += 1;
        return call === 1 ? first.promise : second.promise;
      }, []),
    );

    await act(async () => {
      first.resolve("first");
    });
    act(() => {
      void result.current.reload();
    });
    expect(result.current).toMatchObject({ status: "loading", data: null, refreshing: false });

    await act(async () => {
      second.resolve("second");
    });
    expect(result.current).toMatchObject({ status: "success", data: "second" });
  });

  it("aborts the request of the previous dependencies and ignores its answer", async () => {
    const first = deferred<string>();
    const signals: AbortSignal[] = [];
    const { result, rerender } = renderHook(({ id }) =>
      useAsync(
        (signal) => {
          signals.push(signal);
          return id === 1 ? first.promise : Promise.resolve(`value ${id}`);
        },
        [id],
      ),
    { initialProps: { id: 1 } });

    rerender({ id: 2 });

    expect(signals[0].aborted).toBe(true);
    expect(signals[1].aborted).toBe(false);
    await act(async () => {
      first.resolve("late");
    });
    expect(result.current.data).toBe("value 2");
  });

  it("does not keep the data of another request", async () => {
    const { result, rerender } = renderHook(({ id }) => useAsync(async () => `value ${id}`, [id], true, { keepPreviousData: true }), {
      initialProps: { id: 1 },
    });

    await waitFor(() => expect(result.current.data).toBe("value 1"));
    rerender({ id: 2 });
    expect(result.current).toMatchObject({ status: "loading", data: null });
  });
});
