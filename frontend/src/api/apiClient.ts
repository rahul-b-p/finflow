import createClient from 'openapi-fetch';
import type { components, paths } from './generated/auth';

export type TokenResponse = components['schemas']['TokenResponse'];

export interface SessionTransportState {
  accessToken: string;
  refreshToken: string;
  userId?: string;
}

export interface SessionTransportHooks {
  getSession: () => SessionTransportState | null;
  onTokensRefreshed: (tokens: TokenResponse) => void;
  onSessionRevoked: () => void;
}

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
const PUBLIC_AUTH_PATHS = new Set([
  '/api/v1/auth/login',
  '/api/v1/auth/register',
  '/api/v1/auth/refresh',
  '/api/v1/auth/logout',
  '/api/v1/auth/mfa/verify',
  '/api/v1/auth/oauth2/google',
  '/api/v1/auth/oauth2/google/callback',
  '/api/v1/auth/password-reset/request',
  '/api/v1/auth/password-reset/confirm',
]);
const OPAQUE_ID_SEGMENT = /\bid_[A-Za-z0-9_-]+\b/;

let transportHooks: SessionTransportHooks | null = null;
let inflightRefresh: Promise<TokenResponse | null> | null = null;

export function configureSessionTransport(hooks: SessionTransportHooks) {
  transportHooks = hooks;
}

export function resetSessionTransport() {
  transportHooks = null;
  inflightRefresh = null;
}

function isPublicAuthPath(pathname: string): boolean {
  return PUBLIC_AUTH_PATHS.has(pathname);
}

async function performRefresh(refreshToken: string): Promise<TokenResponse | null> {
  try {
    const response = await fetch(new Request(new URL('/api/v1/auth/refresh', window.location.origin), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      cache: 'no-store',
      credentials: 'same-origin',
      body: JSON.stringify({ refreshToken }),
    }));
    if (!response.ok) {
      transportHooks?.onSessionRevoked();
      return null;
    }
    const tokens = (await response.json()) as TokenResponse;
    if (!tokens?.accessToken || !tokens?.refreshToken || !Number.isFinite(tokens.expiresIn) || tokens.expiresIn <= 0) {
      transportHooks?.onSessionRevoked();
      return null;
    }
    transportHooks?.onTokensRefreshed(tokens);
    return tokens;
  } catch {
    return null;
  }
}

export function refreshSessionOnce(refreshToken: string): Promise<TokenResponse | null> {
  if (!inflightRefresh) {
    inflightRefresh = performRefresh(refreshToken).finally(() => {
      inflightRefresh = null;
    });
  }
  return inflightRefresh;
}

function cloneWithBearer(source: Request, accessToken: string, urlOverride?: string): Request {
  const headers = new Headers(source.headers);
  headers.set('Authorization', `Bearer ${accessToken}`);
  return new Request(urlOverride ?? source, { headers });
}

function resolveSafe449RetryUrl(requestUrl: string, currentOpaqueId: string | undefined): string | null {
  const parsed = new URL(requestUrl);
  const match = parsed.pathname.match(OPAQUE_ID_SEGMENT);
  if (!match) {
    return requestUrl;
  }
  if (!currentOpaqueId || match[0] === currentOpaqueId) {
    return null;
  }
  parsed.pathname = parsed.pathname.replace(match[0], currentOpaqueId);
  return parsed.toString();
}

async function fetchWithSession(request: Request): Promise<Response> {
  const pathname = new URL(request.url).pathname;
  if (isPublicAuthPath(pathname)) {
    return fetch(request);
  }

  const sessionAtStart = transportHooks?.getSession() ?? null;
  const canAttemptRecovery = Boolean(sessionAtStart?.refreshToken);
  const retryTemplate = canAttemptRecovery && SAFE_METHODS.has(request.method.toUpperCase())
    ? request.clone()
    : (canAttemptRecovery ? request.clone() : null);

  let outgoing = request;
  if (sessionAtStart?.accessToken && !outgoing.headers.has('Authorization')) {
    outgoing = cloneWithBearer(outgoing, sessionAtStart.accessToken);
  }

  const response = await fetch(outgoing);
  if ((response.status !== 401 && response.status !== 449) || !sessionAtStart?.refreshToken || !retryTemplate) {
    return response;
  }

  // Reuse tokens if a concurrent call already refreshed this session before we entered refresh.
  const latest = transportHooks?.getSession() ?? null;
  let nextAccessToken: string | null = null;
  if (latest && latest.accessToken !== sessionAtStart.accessToken) {
    nextAccessToken = latest.accessToken;
  } else {
    const refreshed = await refreshSessionOnce(sessionAtStart.refreshToken);
    nextAccessToken = refreshed?.accessToken ?? null;
  }

  if (!nextAccessToken) {
    return response;
  }

  if (response.status === 449) {
    if (!SAFE_METHODS.has(request.method.toUpperCase())) {
      return response;
    }
    const updated = transportHooks?.getSession() ?? null;
    const safeUrl = resolveSafe449RetryUrl(request.url, updated?.userId ?? sessionAtStart.userId);
    if (!safeUrl) {
      return response;
    }
    return fetch(cloneWithBearer(retryTemplate, nextAccessToken, safeUrl));
  }

  return fetch(cloneWithBearer(retryTemplate, nextAccessToken));
}

export const apiClient = createClient<paths>({
  baseUrl: window.location.origin,
  cache: 'no-store',
  credentials: 'same-origin',
  fetch: fetchWithSession,
});
