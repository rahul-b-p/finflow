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

type SessionPolicy = 'auth' | 'rbac';

async function fetchWithSession(request: Request, policy: SessionPolicy): Promise<Response> {
  const url = new URL(request.url);
  if (policy === 'rbac' && url.origin !== window.location.origin) {
    throw new TypeError('RBAC requests must be same-origin');
  }
  if (policy === 'auth' && isPublicAuthPath(url.pathname)) {
    return fetch(request);
  }

  const sessionAtStart = transportHooks?.getSession() ?? null;
  const isSafe = SAFE_METHODS.has(request.method.toUpperCase());
  const retryTemplate = sessionAtStart?.refreshToken && (policy === 'auth' || isSafe)
    ? request.clone()
    : null;

  let outgoing = request;
  if (sessionAtStart?.accessToken && !outgoing.headers.has('Authorization')) {
    outgoing = cloneWithBearer(outgoing, sessionAtStart.accessToken);
  }

  const response = await fetch(outgoing);
  // An RBAC 449 is a stale target in a valid session; only the caller knows its source list.
  const canRecover = response.status === 401 || (policy === 'auth' && response.status === 449);
  if (!canRecover || !sessionAtStart?.refreshToken) {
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

  // RBAC writes can refresh the session for future calls, but never replay here.
  if (!nextAccessToken || !retryTemplate) {
    return response;
  }

  if (response.status === 449) {
    if (!isSafe) {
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

export function createSessionClient<Paths extends object>(basePath: string, policy: SessionPolicy) {
  return createClient<Paths>({
    baseUrl: new URL(basePath, window.location.origin).toString(),
    cache: 'no-store',
    credentials: 'same-origin',
    fetch: (request) => fetchWithSession(request, policy),
  });
}

export const apiClient = createSessionClient<paths>('/', 'auth');
