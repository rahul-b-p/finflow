import { createContext, useContext, useEffect, useState, type ReactNode } from 'react';
import type { components } from '../api/generated/auth';

type Authenticated = components['schemas']['AuthSuccessResponse'];
type MfaChallenge = components['schemas']['MfaChallengeResponse'];
export type WorkspaceSession = Authenticated & { expiresAt: number };

type AuthState =
  | { kind: 'signed-out' }
  | { kind: 'challenge'; challenge: MfaChallenge; expiresAt: number }
  | { kind: 'challenge-ended'; cooldown?: { seconds: number; until: number } }
  | { kind: 'signed-in'; session: WorkspaceSession };

const signedOut: AuthState = { kind: 'signed-out' };
const AuthContext = createContext<{
  state: AuthState;
  acceptSignIn: (result: Authenticated | MfaChallenge) => boolean;
  completeChallenge: (result: Authenticated) => boolean;
  endChallenge: (retryAfter?: number) => void;
  clear: () => void;
} | null>(null);

function sessionFrom(result: Authenticated) {
  if (result.status !== 'AUTHENTICATED' || !result.accessToken || !result.refreshToken ||
      !result.user?.id?.startsWith('id_') || !Number.isFinite(result.expiresIn) || result.expiresIn <= 0) return null;
  return { ...result, expiresAt: Date.now() + result.expiresIn * 1000 };
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<AuthState>(signedOut);

  useEffect(() => {
    if (state.kind !== 'signed-in' && state.kind !== 'challenge') return;
    const expiresAt = state.kind === 'signed-in' ? state.session.expiresAt : state.expiresAt;
    const expired: AuthState = state.kind === 'signed-in' ? signedOut : { kind: 'challenge-ended' };
    const timer = window.setTimeout(() => {
      setState((current) => current === state ? expired : current);
    }, Math.max(0, expiresAt - Date.now()));
    return () => window.clearTimeout(timer);
  }, [state]);

  function acceptSignIn(result: Authenticated | MfaChallenge) {
    if (!Number.isFinite(result.expiresIn) || result.expiresIn <= 0) return false;
    if (result.status === 'MFA_REQUIRED' && result.mfaToken) {
      setState({ kind: 'challenge', challenge: result, expiresAt: Date.now() + result.expiresIn * 1000 });
      return true;
    }
    const session = result.status === 'AUTHENTICATED' && sessionFrom(result);
    if (!session) return false;
    setState({ kind: 'signed-in', session });
    return true;
  }

  function completeChallenge(result: Authenticated) {
    if (state.kind !== 'challenge' || state.expiresAt <= Date.now()) return false;
    const session = sessionFrom(result);
    if (!session) return false;
    // A late response must not sign in after the challenge was cancelled or replaced.
    setState((current) => current === state ? { kind: 'signed-in', session } : current);
    return true;
  }

  function endChallenge(retryAfter?: number) {
    const cooldown = retryAfter === undefined ? undefined : { seconds: retryAfter, until: Date.now() + retryAfter * 1000 };
    setState((current) => current === state && current.kind === 'challenge' ? { kind: 'challenge-ended', cooldown } : current);
  }

  return <AuthContext.Provider value={{ state, acceptSignIn, completeChallenge, endChallenge, clear: () => setState(signedOut) }}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const auth = useContext(AuthContext);
  if (!auth) throw new Error('useAuth requires an AuthProvider');
  return auth;
}
