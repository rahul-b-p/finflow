import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { apiClient, configureSessionTransport, resetSessionTransport } from './apiClient';
import { rbacClient, refetchOnStaleRbacReference } from './rbacClient';

const onSessionRevoked = vi.fn();
const onTokensRefreshed = vi.fn();
const refreshed = {
  accessToken: 'fresh-access',
  refreshToken: 'ff_ref_rotated',
  tokenType: 'Bearer',
  expiresIn: 900,
};

beforeEach(() => {
  let session = {
    accessToken: 'old-access',
    refreshToken: 'ff_ref_original',
    userId: 'id_v1_self',
  };
  configureSessionTransport({
    getSession: () => session,
    onTokensRefreshed: (tokens) => {
      session = { ...session, accessToken: tokens.accessToken, refreshToken: tokens.refreshToken };
      onTokensRefreshed(tokens);
    },
    onSessionRevoked,
  });
});

afterEach(() => {
  resetSessionTransport();
  vi.clearAllMocks();
  vi.unstubAllGlobals();
});

function problem(status: number, errorCode: string) {
  return Response.json({ status, title: errorCode, errorCode }, {
    status,
    headers: { 'Content-Type': 'application/problem+json' },
  });
}

it('shares the bearer refresh with Auth and retries an RBAC read with exactly the original target', async () => {
  const fetch = vi.fn(async (request: Request) => {
    const url = new URL(request.url);
    expect(url.origin).toBe(window.location.origin);
    expect(request.credentials).toBe('same-origin');
    expect(request.cache).toBe('no-store');
    if (url.pathname === '/api/v1/auth/refresh') {
      expect(await request.json()).toEqual({ refreshToken: 'ff_ref_original' });
      return Response.json(refreshed);
    }
    const bearer = request.headers.get('Authorization');
    if (bearer === 'Bearer old-access') return problem(401, 'UNAUTHORIZED');
    expect(bearer).toBe('Bearer fresh-access');
    return Response.json({});
  });
  vi.stubGlobal('fetch', fetch);

  const [rbac, auth] = await Promise.all([
    rbacClient.GET('/requests/{requestRef}', { params: { path: { requestRef: 'id_v1_target' } } }),
    apiClient.POST('/api/v1/auth/mfa/setup'),
  ]);

  expect(rbac.response.status).toBe(200);
  expect(auth.response.status).toBe(200);
  const paths = fetch.mock.calls.map(([request]) => new URL(request.url).pathname);
  expect(paths).toEqual([
    '/api/v1/rbac/requests/id_v1_target',
    '/api/v1/auth/mfa/setup',
    '/api/v1/auth/refresh',
    '/api/v1/rbac/requests/id_v1_target',
    '/api/v1/auth/mfa/setup',
  ]);
  expect(onTokensRefreshed).toHaveBeenCalledOnce();
  expect(onSessionRevoked).not.toHaveBeenCalled();
});

it('returns the stale read error and lets the caller refetch the originating queue', async () => {
  const fetch = vi.fn(async (request: Request) => {
    const url = new URL(request.url);
    if (url.pathname === '/api/v1/rbac/requests/id_v1_stale') {
      return problem(449, 'ID_DECRYPTION_FAILED');
    }
    expect(url.pathname + url.search).toBe('/api/v1/rbac/requests?page=2');
    return Response.json({ page: 2, hasMore: false, items: [] });
  });
  vi.stubGlobal('fetch', fetch);

  const result = await rbacClient.GET('/requests/{requestRef}', {
    params: { path: { requestRef: 'id_v1_stale' } },
  });
  expect(result.response.status).toBe(449);
  expect(result.error?.errorCode).toBe('ID_DECRYPTION_FAILED');
  expect(fetch).toHaveBeenCalledOnce();

  await refetchOnStaleRbacReference(result.response, async () => {
    const queue = await rbacClient.GET('/requests', { params: { query: { page: 2 } } });
    expect(queue.data).toEqual({ page: 2, hasMore: false, items: [] });
  });
  expect(fetch).toHaveBeenCalledTimes(2);
  expect(onTokensRefreshed).not.toHaveBeenCalled();
  expect(onSessionRevoked).not.toHaveBeenCalled();
});

it.each([401, 449])('never replays an RBAC role assignment after HTTP %i', async (status) => {
  const fetch = vi.fn(async (request: Request) => {
    const path = new URL(request.url).pathname;
    if (path === '/api/v1/auth/refresh') return Response.json(refreshed);
    expect(path).toBe('/api/v1/rbac/role-targets/id_v1_target/role');
    expect(request.method).toBe('PUT');
    expect(request.headers.get('Authorization')).toBe('Bearer old-access');
    expect(await request.json()).toEqual({ expectedRole: 'END_USER', role: 'ADMIN' });
    return problem(status, status === 401 ? 'UNAUTHORIZED' : 'ID_DECRYPTION_FAILED');
  });
  vi.stubGlobal('fetch', fetch);

  const result = await rbacClient.PUT('/role-targets/{accountRef}/role', {
    params: { path: { accountRef: 'id_v1_target' } },
    body: { expectedRole: 'END_USER', role: 'ADMIN' },
  });

  expect(result.response.status).toBe(status);
  expect(fetch).toHaveBeenCalledTimes(status === 401 ? 2 : 1);
  expect(onTokensRefreshed).toHaveBeenCalledTimes(status === 401 ? 1 : 0);
  expect(onSessionRevoked).not.toHaveBeenCalled();
});

it('retains session revocation when Auth refresh rejects an RBAC 401', async () => {
  const fetch = vi.fn(async (_request: Request) => problem(401, 'UNAUTHORIZED'));
  vi.stubGlobal('fetch', fetch);

  const result = await rbacClient.GET('/me/access');

  expect(result.response.status).toBe(401);
  expect(fetch.mock.calls.map(([request]) => new URL(request.url).pathname)).toEqual([
    '/api/v1/rbac/me/access',
    '/api/v1/auth/refresh',
  ]);
  expect(onSessionRevoked).toHaveBeenCalledOnce();
});

it('surfaces permission denial without refreshing, refetching, or signing out', async () => {
  const fetch = vi.fn(async () => problem(403, 'FORBIDDEN'));
  const refetch = vi.fn();
  vi.stubGlobal('fetch', fetch);

  const result = await rbacClient.GET('/me/access');
  await refetchOnStaleRbacReference(result.response, refetch);

  expect(result.response.status).toBe(403);
  expect(result.error?.errorCode).toBe('FORBIDDEN');
  expect(fetch).toHaveBeenCalledOnce();
  expect(refetch).not.toHaveBeenCalled();
  expect(onSessionRevoked).not.toHaveBeenCalled();
});

it('does not send the bearer to a cross-origin base override', async () => {
  const fetch = vi.fn();
  vi.stubGlobal('fetch', fetch);

  await expect(rbacClient.GET('/me/access', { baseUrl: 'https://example.invalid' })).rejects.toThrow('same-origin');
  expect(fetch).not.toHaveBeenCalled();
});
