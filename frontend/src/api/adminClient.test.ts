import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { adminClient, withAdminRecovery } from './adminClient';
import { configureSessionTransport, resetSessionTransport } from './apiClient';

const refreshPath = '/api/v1/auth/refresh';
const deletionPath = '/api/v1/admin/accounts/id_target/deletion';
const confirmDeletion = () => adminClient.confirmManagedAccountDeletion('id_target', {
  confirmed: true,
  expectedRevision: 'reviewed-revision',
});
const refreshed = { accessToken: 'fresh-access', refreshToken: 'fresh-refresh', expiresIn: 900 };

beforeEach(() => {
  let session = { accessToken: 'old-access', refreshToken: 'old-refresh' };
  configureSessionTransport({
    getSession: () => session,
    onTokensRefreshed: ({ accessToken, refreshToken }) => { session = { accessToken, refreshToken }; },
    onSessionRevoked: vi.fn(),
  });
});

afterEach(() => {
  resetSessionTransport();
  vi.unstubAllGlobals();
});

function problem(status: number) {
  return Response.json({
    status: 200,
    title: 'private search term',
    detail: 'private account information',
    instance: '/accounts/id_target',
    errorCode: 'private token',
  }, { status, headers: { 'Content-Type': 'application/problem+json' } });
}

it('uses the Admin prefix and sends directory criteria only in a no-store POST body', async () => {
  const search = { mode: 'REGISTERED_EMAIL', term: 'test@example.invalid', size: 25 } as const;
  const fetch = vi.fn(async (request: Request) => {
    expect(request.url).toBe(`${window.location.origin}/api/v1/admin/accounts/search`);
    expect(request.method).toBe('POST');
    expect(request.credentials).toBe('same-origin');
    expect(request.redirect).toBe('error');
    expect(request.cache).toBe('no-store');
    expect(request.headers.get('Authorization')).toBe('Bearer old-access');
    expect(await request.json()).toEqual(search);
    return Response.json({ items: [] });
  });
  vi.stubGlobal('fetch', fetch);

  await expect(adminClient.searchManagedAccounts(search)).resolves.toEqual({ items: [] });
  await expect(adminClient.searchManagedAccounts(search)).resolves.toEqual({ items: [] });
  expect(fetch).toHaveBeenCalledTimes(2);
});

it('uses one shared refresh for concurrent GETs, with no second retry on another 401', async () => {
  const fetch = vi.fn(async (request: Request) => {
    if (new URL(request.url).pathname === refreshPath) return Response.json(refreshed);
    expect(request.cache).toBe('no-store');
    expect(request.redirect).toBe('error');
    return problem(401);
  });
  vi.stubGlobal('fetch', fetch);

  const results = await Promise.allSettled([adminClient.getOperationsOverview(), adminClient.listAuditSources()]);
  expect(results).toEqual(Array(2).fill(expect.objectContaining({
    status: 'rejected', reason: expect.objectContaining({ status: 401, kind: 'session' }),
  })));
  const requests = fetch.mock.calls.map(([r]) => [new URL(r.url).pathname, r.headers.get('Authorization')]);
  expect(requests).toEqual([
    ['/api/v1/admin/overview', 'Bearer old-access'],
    ['/api/v1/admin/audit/sources', 'Bearer old-access'],
    [refreshPath, null],
    ['/api/v1/admin/overview', 'Bearer fresh-access'],
    ['/api/v1/admin/audit/sources', 'Bearer fresh-access'],
  ]);
});

it.each([401, 404, 408, 409, 449, 503, 'network', 'invalid-success'] as const)(
  'clears the reviewed deletion and reloads current state without replay after %s',
  async (failure) => {
    const events: string[] = [];
    const fetch = vi.fn(async (request: Request) => {
      const path = new URL(request.url).pathname;
      events.push(path);
      if (path === refreshPath) return Response.json(refreshed);
      if (path === '/api/v1/admin/accounts/search') return Response.json({ items: [] });
      expect(path).toBe(deletionPath);
      expect(request.method).toBe('POST');
      expect(await request.json()).toEqual({ confirmed: true, expectedRevision: 'reviewed-revision' });
      if (failure === 'network') throw new Error('private transport diagnostic');
      if (failure === 'invalid-success') return new Response('private malformed response');
      return problem(failure);
    });
    vi.stubGlobal('fetch', fetch);

    await expect(withAdminRecovery(confirmDeletion, {
      clear: () => { events.push('clear'); },
      reload: () => adminClient.searchManagedAccounts({ size: 25 }),
    })).rejects.toMatchObject({ name: 'AdminRequestError', recovery: 'clear-and-reload' });
    expect(events).toEqual([
      deletionPath, ...(failure === 401 ? [refreshPath] : []), 'clear', '/api/v1/admin/accounts/search',
    ]);
  },
);

it('accepts the contract’s 204 deletion response', async () => {
  const fetch = vi.fn(async () => new Response(null, { status: 204 }));
  vi.stubGlobal('fetch', fetch);
  await expect(confirmDeletion()).resolves.toBeUndefined();
  expect(fetch).toHaveBeenCalledOnce();
});

it.each([400, 449])('restarts directory pagination without the unusable cursor after %i', async (status) => {
  const fetch = vi.fn(async (request: Request) => {
    const body = await request.json();
    return body.cursor ? problem(status) : Response.json({ items: [] });
  });
  vi.stubGlobal('fetch', fetch);
  const page: { size: number; cursor?: string } = { size: 25, cursor: 'id_old_cursor' };

  await expect(withAdminRecovery(() => adminClient.searchManagedAccounts(page), {
    clear: () => { delete page.cursor; },
    reload: () => adminClient.searchManagedAccounts(page),
  })).rejects.toMatchObject({ status, recovery: 'clear-and-reload' });
  expect(page.cursor).toBeUndefined();
  expect(fetch).toHaveBeenCalledTimes(2);
});

it('does not echo Problem Details or turn ordinary denial into recovery', async () => {
  const fetch = vi.fn(async () => problem(403));
  vi.stubGlobal('fetch', fetch);
  const clear = vi.fn();
  const reload = vi.fn();

  const error = await withAdminRecovery(() => adminClient.getManagedAccount('id_target'), { clear, reload })
    .catch((failure: unknown) => failure);
  expect(error).toEqual(Object.assign(new Error('You do not have permission for this Admin operation.'), {
    name: 'AdminRequestError', status: 403, kind: 'forbidden', recovery: 'none',
  }));
  expect(Object.keys(error as object).sort()).toEqual(['kind', 'name', 'recovery', 'status']);
  expect(clear).not.toHaveBeenCalled();
  expect(reload).not.toHaveBeenCalled();
  expect(fetch).toHaveBeenCalledOnce();
});

it('discards a stale detail reference and reloads the source without refreshing the session', async () => {
  const fetch = vi.fn(async (request: Request) => {
    if (new URL(request.url).pathname === '/api/v1/admin/registrations/id_stale') return problem(449);
    return Response.json({ items: [] });
  });
  vi.stubGlobal('fetch', fetch);
  let selected: string | undefined = 'id_stale';
  await expect(withAdminRecovery(() => adminClient.getRegistration(selected!), {
    clear: () => { selected = undefined; },
    reload: () => adminClient.listPendingRegistrations(),
  })).rejects.toMatchObject({ status: 449, kind: 'staleReference' });
  expect(selected).toBeUndefined();
  expect(fetch.mock.calls.map(([r]) => new URL(r.url).pathname)).toEqual([
    '/api/v1/admin/registrations/id_stale', '/api/v1/admin/registrations',
  ]);
});

it('refreshes after a directory POST 401 but does not replay its body', async () => {
  const fetch = vi.fn(async (request: Request) => new URL(request.url).pathname === refreshPath
    ? Response.json(refreshed)
    : problem(401));
  vi.stubGlobal('fetch', fetch);

  await expect(adminClient.searchManagedAccounts({ size: 25 })).rejects.toMatchObject({
    status: 401, kind: 'session', recovery: 'clear',
  });
  expect(fetch.mock.calls.map(([r]) => new URL(r.url).pathname)).toEqual([
    '/api/v1/admin/accounts/search', refreshPath,
  ]);
});

it('rejects a path-normalizing reference without issuing a request', async () => {
  const fetch = vi.fn();
  vi.stubGlobal('fetch', fetch);
  await expect(adminClient.getManagedAccount('..')).rejects.toMatchObject({ status: 400, kind: 'invalid' });
  expect(fetch).not.toHaveBeenCalled();
});
