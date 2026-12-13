import { act, renderHook } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { usePoll } from "@/hooks/use-poll";

afterEach(() => {
  vi.useRealTimers();
});

function setup(active: boolean, inFlight = false) {
  const reload = vi.fn(async () => undefined);
  const view = renderHook(
    (props: { active: boolean; inFlight: boolean }) =>
      usePoll({ status: props.inFlight ? "loading" : "success", refreshing: false, reload }, props.active),
    { initialProps: { active, inFlight } },
  );
  return { reload, ...view };
}

describe("usePoll", () => {
  it("reloads every five seconds while it is active", () => {
    vi.useFakeTimers();
    const { reload, result } = setup(true);

    expect(result.current).toBe(true);
    act(() => vi.advanceTimersByTime(4_999));
    expect(reload).not.toHaveBeenCalled();
    act(() => vi.advanceTimersByTime(1));
    expect(reload).toHaveBeenCalledTimes(1);
    act(() => vi.advanceTimersByTime(5_000));
    expect(reload).toHaveBeenCalledTimes(2);
  });

  it("skips a tick while a request is in flight", () => {
    vi.useFakeTimers();
    const { reload, rerender } = setup(true);

    act(() => vi.advanceTimersByTime(5_000));
    expect(reload).toHaveBeenCalledTimes(1);

    rerender({ active: true, inFlight: true });
    act(() => vi.advanceTimersByTime(15_000));
    expect(reload).toHaveBeenCalledTimes(1);

    rerender({ active: true, inFlight: false });
    act(() => vi.advanceTimersByTime(5_000));
    expect(reload).toHaveBeenCalledTimes(2);
  });

  it("stops when nothing is active any more, and when the page is left", () => {
    vi.useFakeTimers();
    const { reload, rerender, unmount } = setup(true);

    act(() => vi.advanceTimersByTime(5_000));
    rerender({ active: false, inFlight: false });
    act(() => vi.advanceTimersByTime(30_000));
    expect(reload).toHaveBeenCalledTimes(1);

    rerender({ active: true, inFlight: false });
    act(() => vi.advanceTimersByTime(5_000));
    expect(reload).toHaveBeenCalledTimes(2);
    unmount();
    act(() => vi.advanceTimersByTime(30_000));
    expect(reload).toHaveBeenCalledTimes(2);
  });

  it("never arms a timer while it is inactive", () => {
    vi.useFakeTimers();
    const { reload, result } = setup(false);

    expect(result.current).toBe(false);
    act(() => vi.advanceTimersByTime(30_000));
    expect(reload).not.toHaveBeenCalled();
  });
});
