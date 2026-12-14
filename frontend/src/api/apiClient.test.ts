import { afterEach, expect, it, vi } from 'vitest';
import { apiClient, configureSessionTransport, resetSessionTransport } from './apiClient';

afterEach(() => {
  resetSessionTransport();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

it('coordinates one shared in-flight refresh for concurrent 401 responses and retries once', async () => {
  let session = {
    accessToken: 'expired-access',
    refreshToken: 'ff_ref_original',
    userId: 'id_v1_current',
  };
  const onSessionRevoked = vi.fn();
  const onTokensRefreshed = vi.fn((tokens) => {
    session = { ...session, accessToken: tokens.accessToken, refreshToken: tokens.refreshToken };
  });
  configureSessionTransport({
    getSession: () => session,
    onTokensRefreshed,
    onSessionRevoked,
  });

  let refreshCount = 0;
  const fetch = vi.fn(async (request: Request) => {
    const path = new URL(request.url).pathname;
    if (path === '/api/v1/auth/refresh') {
      refreshCount += 1;
      expect(await request.json()).toEqual({ refreshToken: 'ff_ref_original' });
      return Response.json({
        accessToken: 'fresh-access',
        refreshToken: 'ff_ref_rotated',
        tokenType: 'Bearer',
        expiresIn: 900,
      }, { status: 200 });
    }
    if (path === '/api/v1/auth/mfa/setup') {
      if (request.headers.get('Authorization') === 'Bearer fresh-access') {
        return Response.json({ secret: 'JBSWY3DPEHPK3PXP', qrCodeUri: 'otpauth://totp/FinFlow:test' }, { status: 200 });
      }
      return Response.json({ status: 401 }, { status: 401 });
    }
    throw new Error(`Unexpected request: ${path}`);
  });
  vi.stubGlobal('fetch', fetch);

  const [first, second] = await Promise.all([
    apiClient.POST('/api/v1/auth/mfa/setup'),
    apiClient.POST('/api/v1/auth/mfa/setup'),
  ]);

  expect(first.response.status).toBe(200);
  expect(second.response.status).toBe(200);
  expect(refreshCount).toBe(1);
  expect(onTokensRefreshed).toHaveBeenCalledOnce();
  expect(onSessionRevoked).not.toHaveBeenCalled();
});

it('recovers a safe GET with HTTP 449 once when a newer opaque ID is available', async () => {
  let session = {
    accessToken: 'old-access',
    refreshToken: 'ff_ref_original',
    userId: 'id_v1_current',
  };
  configureSessionTransport({
    getSession: () => session,
    onTokensRefreshed: (tokens) => {
      session = { ...session, accessToken: tokens.accessToken, refreshToken: tokens.refreshToken };
    },
    onSessionRevoked: vi.fn(),
  });

  const fetch = vi.fn(async (request: Request) => {
    const path = new URL(request.url).pathname;
    if (path === '/api/v1/auth/refresh') {
      return Response.json({
        accessToken: 'fresh-access',
        refreshToken: 'ff_ref_rotated',
        tokenType: 'Bearer',
        expiresIn: 900,
      }, { status: 200 });
    }
    if (path === '/api/v1/users/id_v1_stale') {
      return Response.json({ status: 449, code: 'ID_DECRYPTION_FAILED' }, { status: 449 });
    }
    if (path === '/api/v1/users/id_v1_current') {
      expect(request.headers.get('Authorization')).toBe('Bearer fresh-access');
      return Response.json({ id: 'id_v1_current' }, { status: 200 });
    }
    throw new Error(`Unexpected request: ${path}`);
  });
  vi.stubGlobal('fetch', fetch);

  const res = await apiClient.request('get', '/api/v1/users/id_v1_stale' as never);
  expect(res.response.status).toBe(200);
  expect(fetch).toHaveBeenCalledTimes(3);
});

it('surfaces HTTP 449 without retrying unsafe methods or an already-current opaque ID', async () => {
  let session = {
    accessToken: 'old-access',
    refreshToken: 'ff_ref_original',
    userId: 'id_v1_current',
  };
  configureSessionTransport({
    getSession: () => session,
    onTokensRefreshed: (tokens) => {
      session = { ...session, accessToken: tokens.accessToken, refreshToken: tokens.refreshToken };
    },
    onSessionRevoked: vi.fn(),
  });

  const fetch = vi.fn(async (request: Request) => {
    const path = new URL(request.url).pathname;
    if (path === '/api/v1/auth/refresh') {
      return Response.json({
        accessToken: 'fresh-access',
        refreshToken: 'ff_ref_rotated',
        tokenType: 'Bearer',
        expiresIn: 900,
      }, { status: 200 });
    }
    if (path === '/api/v1/users/id_v1_current' || path === '/api/v1/auth/mfa/setup') {
      return Response.json({ status: 449, code: 'ID_DECRYPTION_FAILED' }, { status: 449 });
    }
    throw new Error(`Unexpected request: ${path}`);
  });
  vi.stubGlobal('fetch', fetch);

  const safeSameId = await apiClient.request('get', '/api/v1/users/id_v1_current' as never);
  expect(safeSameId.response.status).toBe(449);
  expect(fetch).toHaveBeenCalledTimes(2); // initial GET + 1 refresh, no retry with same corrupted ID

  const unsafePost = await apiClient.POST('/api/v1/auth/mfa/setup');
  expect(unsafePost.response.status).toBe(449);
  expect(fetch).toHaveBeenCalledTimes(4); // initial POST + 1 refresh, no unsafe retry
});

it('revokes local session state when refresh returns 401', async () => {
  const session = {
    accessToken: 'revoked-access',
    refreshToken: 'ff_ref_revoked',
    userId: 'id_v1_current',
  };
  const onSessionRevoked = vi.fn();
  configureSessionTransport({
    getSession: () => session,
    onTokensRefreshed: vi.fn(),
    onSessionRevoked,
  });

  const fetch = vi.fn(async () => Response.json({ status: 401 }, { status: 401 }));
  vi.stubGlobal('fetch', fetch);

  const res = await apiClient.POST('/api/v1/auth/mfa/setup');
  expect(res.response.status).toBe(401);
  expect(onSessionRevoked).toHaveBeenCalledOnce();
  expect(fetch).toHaveBeenCalledTimes(2);
});
