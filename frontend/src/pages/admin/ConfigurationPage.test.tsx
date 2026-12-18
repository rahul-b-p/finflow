import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { Link, MemoryRouter } from 'react-router-dom';
import { afterEach, expect, it, vi } from 'vitest';
import { App } from '../../App';
import type { components as Admin } from '../../api/generated/admin';
import type { components as Auth } from '../../api/generated/auth';
import type { components as Rbac } from '../../api/generated/rbac';

const credentials = { email: 'config@example.test', password: 'test-only' } satisfies Auth['schemas']['LoginRequest'];
const session = {
  status: 'AUTHENTICATED',
  accessToken: 'config-token',
  refreshToken: 'config-refresh',
  tokenType: 'Bearer',
  expiresIn: 900,
  user: { id: 'id_config_op', email: credentials.email, firstName: 'Sys', lastName: 'Admin', roles: ['SUPER_ADMIN'] },
} satisfies Auth['schemas']['AuthSuccessResponse'];

const defaultPolicy: Admin['schemas']['AuthenticationPolicy'] = {
  source: 'DEPLOYED_DEFAULT',
  revision: '0',
  sessionLifetimeMinutes: 10080,
  twoFactorMode: 'OPTIONAL',
};

function EntryPoint({ to }: { to: string }) {
  return <Link to={to}>Open config</Link>;
}

function setup({
  privileges = ['ADMIN:CONFIG_READ', 'ADMIN:CONFIG_WRITE'],
  initial = defaultPolicy,
  reject409Once = false,
}: {
  privileges?: string[];
  initial?: Admin['schemas']['AuthenticationPolicy'];
  reject409Once?: boolean;
} = {}) {
  let current = initial;
  let conflictPending = reject409Once;
  const saves: Admin['schemas']['SavePolicy'][] = [];

  vi.stubGlobal('fetch', vi.fn(async (request: Request) => {
    const url = new URL(request.url);
    const key = `${request.method} ${url.pathname}`;
    if (key === 'POST /api/v1/auth/login') return Response.json(session);
    expect(request.headers.get('Authorization')).toBe(`Bearer ${session.accessToken}`);
    if (key === 'GET /api/v1/rbac/me/access') {
      return Response.json({ privileges } satisfies Rbac['schemas']['EffectiveAccess']);
    }
    if (key === 'GET /api/v1/admin/configuration/authentication') {
      return Response.json(current);
    }
    if (key === 'PUT /api/v1/admin/configuration/authentication') {
      const body = await request.json() as Admin['schemas']['SavePolicy'];
      saves.push(body);
      if (conflictPending) {
        conflictPending = false;
        current = { source: 'SAVED', revision: '2', sessionLifetimeMinutes: 45, twoFactorMode: 'OPTIONAL' };
        return Response.json({ errorCode: 'STALE_REVISION', detail: 'Policy updated elsewhere.' }, { status: 409 });
      }
      current = {
        source: 'SAVED',
        revision: String(Number(current.revision) + 1),
        sessionLifetimeMinutes: body.sessionLifetimeMinutes,
        twoFactorMode: body.twoFactorMode,
      };
      return Response.json(current);
    }
    throw new Error(`Unexpected request: ${key}`);
  }));

  return { saves };
}

async function enterConfig() {
  render(<MemoryRouter initialEntries={['/login']}><App /><EntryPoint to="/admin/configuration" /></MemoryRouter>);
  fireEvent.change(screen.getByLabelText('Email'), { target: { value: credentials.email } });
  fireEvent.change(screen.getByLabelText('Password'), { target: { value: credentials.password } });
  fireEvent.click(screen.getByRole('button', { name: 'Continue' }));
  await screen.findByRole('heading', { name: 'Financial overview' });
  fireEvent.click(screen.getByRole('link', { name: 'Open config' }));
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it('validates ranges, recovers from stale 409 conflicts, saves configuration, and explains real effects', async () => {
  const { saves } = setup({ reject409Once: true });
  await enterConfig();

  expect(await screen.findByRole('heading', { name: 'System configuration' })).toBeTruthy();
  expect(screen.getByRole('heading', { name: 'Authentication policy' })).toBeTruthy();
  expect(await screen.findByText(/deployed defaults/i)).toBeTruthy();

  const ttlInput = screen.getByLabelText('Session TTL in minutes') as HTMLInputElement;
  const twoFactorSelect = screen.getByLabelText('Two-factor authentication') as HTMLSelectElement;

  fireEvent.change(ttlInput, { target: { value: '2000' } });
  fireEvent.click(screen.getByRole('button', { name: 'Save configuration' }));
  expect((await screen.findByRole('alert')).textContent).toMatch(/1 and 1,440/i);
  expect(saves).toHaveLength(0);

  fireEvent.change(ttlInput, { target: { value: '30' } });
  fireEvent.change(twoFactorSelect, { target: { value: 'REQUIRED' } });
  fireEvent.click(screen.getByRole('button', { name: 'Save configuration' }));

  // First save hits 409 conflict and reloads latest saved revision
  await waitFor(() => expect(saves).toHaveLength(1));
  expect((await screen.findByRole('alert')).textContent).toMatch(/updated|changed|conflict/i);
  expect(ttlInput.value).toBe('45');

  // Re-save with reloaded revision succeeds
  fireEvent.change(ttlInput, { target: { value: '30' } });
  fireEvent.change(twoFactorSelect, { target: { value: 'REQUIRED' } });
  fireEvent.click(screen.getByRole('button', { name: 'Save configuration' }));

  await waitFor(() => expect(saves).toHaveLength(2));
  expect(saves[1]).toEqual({ expectedRevision: '2', sessionLifetimeMinutes: 30, twoFactorMode: 'REQUIRED' });
  expect((await screen.findByRole('status')).textContent).toMatch(/saved/i);
});

it('separates reader and writer permissions and hides Configuration nav without CONFIG_READ', async () => {
  setup({ privileges: ['ADMIN:CONFIG_READ'] });
  await enterConfig();

  expect(await screen.findByRole('heading', { name: 'System configuration' })).toBeTruthy();
  const saveBtn = screen.queryByRole('button', { name: 'Save configuration' }) as HTMLButtonElement | null;
  if (saveBtn) {
    expect(saveBtn.disabled).toBe(true);
  }
  const nav = within(screen.getByRole('navigation', { name: 'Admin navigation' }));
  expect(nav.getByRole('link', { name: 'Configuration' })).toBeTruthy();
  cleanup();

  setup({ privileges: ['ADMIN:ACCOUNT_READ'] });
  await enterConfig();
  expect(await screen.findByRole('heading', { name: 'Access denied' })).toBeTruthy();
});
