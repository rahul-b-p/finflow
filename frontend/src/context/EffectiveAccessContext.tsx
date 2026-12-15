import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from 'react';
import { useLocation } from 'react-router-dom';
import { rbacClient } from '../api/rbacClient';
import { useAuth } from './AuthContext';

export const RBAC = {
  featureRead: 'RBAC:FEATURE_READ',
  requestCreate: 'RBAC:REQUEST_CREATE',
  requestReview: 'RBAC:REQUEST_REVIEW',
  roleRead: 'RBAC:ROLE_READ',
  defaultsWrite: 'RBAC:DEFAULTS_WRITE',
  roleWrite: 'RBAC:ROLE_WRITE',
} as const;

/** A single required code, or alternative codes (any one is sufficient). */
export type PrivilegeRequirement = string | readonly string[];
type AccessState =
  | { kind: 'checking' | 'denied' | 'unavailable' }
  | { kind: 'ready'; privileges: ReadonlySet<string> };

const checking: AccessState = { kind: 'checking' };
const EffectiveAccessContext = createContext<{
  state: AccessState;
  allows: (required: PrivilegeRequirement) => boolean;
  refresh: () => Promise<void>;
  revalidateAfterResponse: (response: Response) => Promise<void>;
} | null>(null);

export function EffectiveAccessProvider({ children }: { children: ReactNode }) {
  const { state } = useAuth();
  // Auth's opaque user ID is bound to the server session and survives bearer refresh.
  const session = state.kind === 'signed-in' ? state.session : null;
  return <SessionAccess key={session?.user.id} token={session?.accessToken}>{children}</SessionAccess>;
}

function SessionAccess({ children, token }: { children: ReactNode; token?: string }) {
  const location = useLocation();
  const [snapshot, setSnapshot] = useState<{ location: typeof location; state: AccessState }>();
  const inflight = useRef<AbortController | undefined>(undefined);

  const refresh = useCallback(async () => {
    if (!token) return;
    inflight.current?.abort();
    const controller = new AbortController();
    inflight.current = controller;
    let state: AccessState;
    try {
      const { data, response } = await rbacClient.GET('/me/access', { signal: controller.signal });
      state = response.ok && Array.isArray(data?.privileges) && data.privileges.every((code) => typeof code === 'string')
        ? { kind: 'ready', privileges: new Set(data.privileges) }
        : { kind: response.status === 403 ? 'denied' : 'unavailable' };
    } catch {
      state = { kind: 'unavailable' };
    }
    if (!controller.signal.aborted) setSnapshot({ location, state });
  }, [location, token]);

  useEffect(() => {
    void refresh();
    return () => inflight.current?.abort();
  }, [refresh]);

  const revalidateAfterResponse = useCallback(async (response: Response) => {
    if ([401, 403, 404, 409, 449, 503].includes(response.status)) await refresh();
  }, [refresh]);

  // Never admit a new route with the previous route's snapshot. A same-route
  // refresh keeps the screen mounted until the server answers (or fails closed).
  const state = token && snapshot?.location === location ? snapshot.state : checking;
  function allows(required: PrivilegeRequirement) {
    if (state.kind !== 'ready') return false;
    return typeof required === 'string' ? state.privileges.has(required)
      : required.some((code) => state.privileges.has(code));
  }

  return <EffectiveAccessContext.Provider value={{ state, allows, refresh, revalidateAfterResponse }}>
    {children}
  </EffectiveAccessContext.Provider>;
}

export function useEffectiveAccess() {
  const access = useContext(EffectiveAccessContext);
  if (!access) throw new Error('useEffectiveAccess requires an EffectiveAccessProvider');
  return access;
}
