import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from 'react';
import {
  apiClient,
  configureSessionTransport,
  resetSessionTransport,
  type TokenResponse,
} from '../api/apiClient';
import type { components } from '../api/generated/auth';

type Authenticated = components['schemas']['AuthSuccessResponse'];
type MfaChallenge = components['schemas']['MfaChallengeResponse'];
type RequiredEnrollment = components['schemas']['RequiredEnrollmentResponse'];
export type WorkspaceSession = Authenticated & { expiresAt: number };

type AuthState =
  | { kind: 'signed-out' }
  | { kind: 'challenge'; challenge: MfaChallenge; expiresAt: number }
  | { kind: 'enrollment'; enrollment: RequiredEnrollment; expiresAt: number }
  | { kind: 'challenge-ended'; cooldown?: { seconds: number; until: number } }
  | { kind: 'signed-in'; session: WorkspaceSession };

const signedOut: AuthState = { kind: 'signed-out' };
const AuthContext = createContext<{
  state: AuthState;
  acceptSignIn: (result: Authenticated | MfaChallenge | RequiredEnrollment) => boolean;
  completeChallenge: (result: Authenticated) => boolean;
  endChallenge: (retryAfter?: number) => void;
  logout: () => Promise<void>;
  clear: () => void;
} | null>(null);

function sessionFrom(result: Authenticated) {
  if (result.status !== 'AUTHENTICATED' || !result.accessToken || !result.refreshToken ||
      !result.user?.id?.startsWith('id_') || !Number.isFinite(result.expiresIn) || result.expiresIn <= 0) return null;
  return { ...result, expiresAt: Date.now() + result.expiresIn * 1000 };
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<AuthState>(signedOut);
  const stateRef = useRef<AuthState>(state);
  stateRef.current = state;

  const clear = useCallback(() => {
    setState(signedOut);
  }, []);

  useEffect(() => {
    configureSessionTransport({
      getSession: () => {
        const current = stateRef.current;
        if (current.kind !== 'signed-in') return null;
        return {
          accessToken: current.session.accessToken,
          refreshToken: current.session.refreshToken,
          userId: current.session.user.id,
        };
      },
      onTokensRefreshed: (tokens: TokenResponse) => {
        setState((current) => {
          if (current.kind !== 'signed-in') return current;
          return {
            kind: 'signed-in',
            session: {
              ...current.session,
              accessToken: tokens.accessToken,
              refreshToken: tokens.refreshToken,
              tokenType: tokens.tokenType,
              expiresIn: tokens.expiresIn,
              expiresAt: Date.now() + tokens.expiresIn * 1000,
            },
          };
        });
      },
      onSessionRevoked: clear,
    });
    return () => resetSessionTransport();
  }, [clear]);

  useEffect(() => {
    if (state.kind !== 'signed-in' && state.kind !== 'challenge' && state.kind !== 'enrollment') return;
    const expiresAt = state.kind === 'signed-in' ? state.session.expiresAt : state.expiresAt;
    const expired: AuthState = state.kind === 'signed-in' ? signedOut : { kind: 'challenge-ended' };
    const timer = window.setTimeout(() => {
      setState((current) => current === state ? expired : current);
    }, Math.max(0, expiresAt - Date.now()));
    return () => window.clearTimeout(timer);
  }, [state]);

  function acceptSignIn(result: Authenticated | MfaChallenge | RequiredEnrollment) {
    if (!Number.isFinite(result.expiresIn) || result.expiresIn <= 0) return false;
    if (result.status === 'MFA_REQUIRED' && result.mfaToken) {
      setState({ kind: 'challenge', challenge: result, expiresAt: Date.now() + result.expiresIn * 1000 });
      return true;
    }
    if (result.status === 'MFA_ENROLLMENT_REQUIRED' && result.enrollmentToken) {
      setState({ kind: 'enrollment', enrollment: result, expiresAt: Date.now() + result.expiresIn * 1000 });
      return true;
    }
    const session = result.status === 'AUTHENTICATED' && sessionFrom(result);
    if (!session) return false;
    setState({ kind: 'signed-in', session });
    return true;
  }

  function completeChallenge(result: Authenticated) {
    if ((state.kind !== 'challenge' && state.kind !== 'enrollment') || state.expiresAt <= Date.now()) return false;
    const session = sessionFrom(result);
    if (!session) return false;
    // A late response must not sign in after the challenge was cancelled or replaced.
    setState((current) => current === state ? { kind: 'signed-in', session } : current);
    return true;
  }

  function endChallenge(retryAfter?: number) {
    const cooldown = retryAfter === undefined ? undefined : { seconds: retryAfter, until: Date.now() + retryAfter * 1000 };
    setState((current) => current === state && (current.kind === 'challenge' || current.kind === 'enrollment')
      ? { kind: 'challenge-ended', cooldown } : current);
  }

  const logout = useCallback(async () => {
    const current = stateRef.current;
    if (current.kind === 'signed-in') {
      try {
        await apiClient.POST('/api/v1/auth/logout', {
          headers: { Authorization: `Bearer ${current.session.accessToken}` },
          cache: 'no-store',
        });
      } catch {
        // Clear local state even if the remote session was already revoked or unreachable.
      }
    }
    setState(signedOut);
  }, []);

  return (
    <AuthContext.Provider value={{ state, acceptSignIn, completeChallenge, endChallenge, logout, clear }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const auth = useContext(AuthContext);
  if (!auth) throw new Error('useAuth requires an AuthProvider');
  return auth;
}
