"use client";

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { authApi } from "@/lib/api/auth";
import { ApiError, setCsrfToken, setUnauthorizedHandler } from "@/lib/api/client";
import type { MeOut } from "@/lib/api/types";
import { isFramed } from "@/lib/frame";

export type SessionStatus = "loading" | "authenticated" | "anonymous" | "error";

export const FRAMED_NOTICE =
  "You were signed out because this page is embedded in another site and the browser did not send the session cookie. Open the preview in its own tab to sign in.";
const EXPIRED_NOTICE = "Your session has ended. Sign in again.";

export interface SessionValue {
  status: SessionStatus;
  me: MeOut | null;
  error: ApiError | null;
  /** A message for the visitor about what happened to the session. */
  notice: string | null;
  clearNotice: () => void;
  /** Whether the signed-in user holds an API permission such as `asset.create`. */
  can: (permission: string) => boolean;
  signIn: (me: MeOut) => void;
  signOut: () => Promise<void>;
  /** Forgets the session after the API has already ended it, and says why. */
  endSession: (notice: string) => void;
  refresh: () => void;
}

const SessionContext = createContext<SessionValue | null>(null);

export function SessionProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<SessionStatus>("loading");
  const [me, setMe] = useState<MeOut | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [nonce, setNonce] = useState(0);

  const statusRef = useRef(status);
  useEffect(() => {
    statusRef.current = status;
  }, [status]);

  useEffect(() => {
    const controller = new AbortController();
    authApi.me(controller.signal).then(
      (current) => {
        if (controller.signal.aborted) return;
        setCsrfToken(current.csrf_token);
        setMe(current);
        setError(null);
        setStatus("authenticated");
      },
      (cause: unknown) => {
        if (controller.signal.aborted) return;
        setCsrfToken(null);
        setMe(null);
        if (cause instanceof ApiError && cause.status === 401) {
          setError(null);
          setStatus("anonymous");
        } else {
          setError(cause instanceof ApiError ? cause : new ApiError(0, null));
          setStatus("error");
        }
      },
    );
    return () => controller.abort();
  }, [nonce]);

  // The API answered 401 although the app believed it was signed in: either
  // the session ended, or the browser withheld the cookie from this frame.
  useEffect(() => {
    setUnauthorizedHandler(() => {
      if (statusRef.current !== "authenticated") return;
      setCsrfToken(null);
      setMe(null);
      setStatus("anonymous");
      setNotice(isFramed() ? FRAMED_NOTICE : EXPIRED_NOTICE);
    });
    return () => setUnauthorizedHandler(null);
  }, []);

  const signIn = useCallback((next: MeOut) => {
    setCsrfToken(next.csrf_token);
    setMe(next);
    setError(null);
    setNotice(null);
    setStatus("authenticated");
  }, []);

  const signOut = useCallback(async () => {
    try {
      await authApi.logout();
    } catch {
      // The local session is cleared whether or not the API answered.
    }
    setCsrfToken(null);
    setMe(null);
    setError(null);
    setNotice(null);
    setStatus("anonymous");
  }, []);

  const endSession = useCallback((message: string) => {
    setCsrfToken(null);
    setMe(null);
    setError(null);
    setNotice(message);
    setStatus("anonymous");
  }, []);

  const can = useCallback((permission: string) => me?.permissions.includes(permission) ?? false, [me]);

  const clearNotice = useCallback(() => setNotice(null), []);
  const refresh = useCallback(() => setNonce((value) => value + 1), []);

  const value = useMemo<SessionValue>(
    () => ({ status, me, error, notice, clearNotice, can, signIn, signOut, endSession, refresh }),
    [status, me, error, notice, clearNotice, can, signIn, signOut, endSession, refresh],
  );

  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>;
}

export function useSession(): SessionValue {
  const value = useContext(SessionContext);
  if (!value) throw new Error("useSession must be used inside SessionProvider");
  return value;
}
