/** Whether the app runs inside a frame (the preview pane, for example). */
export function isFramed(): boolean {
  if (typeof window === "undefined") return false;
  try {
    return window.self !== window.top;
  } catch {
    // A sandboxed frame without allow-same-origin cannot read window.top.
    return true;
  }
}

/** A subscription that never fires, for client-only values. */
export function noopSubscribe(): () => void {
  return () => undefined;
}
