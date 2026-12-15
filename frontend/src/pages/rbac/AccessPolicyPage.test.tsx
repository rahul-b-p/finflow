import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { Link, MemoryRouter } from 'react-router-dom';
import { afterEach, expect, it, vi } from 'vitest';
import { App } from '../../App';
import type { components } from '../../api/generated/rbac';

type DefaultPolicy = components['schemas']['DefaultPolicy'];
type RoleSummary = components['schemas']['RoleSummary'];
type RoleTarget = components['schemas']['RoleTarget'];

const roles: RoleSummary[] = [
  { role: 'SUPER_ADMIN', description: 'Manages access policy, role assignments, and privilege reviews.' },
  { role: 'ADMIN', description: 'Reviews member privilege requests and reads the role catalog.' },
  { role: 'END_USER', description: 'Uses member features according to current privileges.' },
];

const initialPolicy: DefaultPolicy = {
  revision: 1,
  selected: ['RBAC:FEATURE_READ', 'RBAC:REQUEST_CREATE'],
  requiredPrivileges: ['RBAC:FEATURE_READ', 'RBAC:REQUEST_CREATE'],
  eligible: [
    { privilege: 'RBAC:FEATURE_READ', label: 'Read own features and privilege requests' },
    { privilege: 'RBAC:REQUEST_CREATE', label: 'Request a privilege' },
    { privilege: 'SERVICE:READ', label: 'View subscribed services' },
  ],
};

const targetPage0: RoleTarget[] = [
  { accountRef: 'id_acct_1', role: 'END_USER', accountLabel: 'Account •••• A1B2C3D4', allowedRoles: ['END_USER', 'ADMIN', 'SUPER_ADMIN'] },
];
const targetPage1: RoleTarget[] = [
  { accountRef: 'id_acct_2', role: 'ADMIN', accountLabel: 'Account •••• E5F60718', allowedRoles: ['END_USER', 'ADMIN'] },
];

function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

function setup(options: {
  initialPath?: string;
  privileges?: string[];
  rolesStatus?: number;
  defaultsStatus?: number;
  defaultsWriteStatus?: number;
  defaultsErrorCode?: string;
  targetsStatus?: number;
  assignStatus?: number;
  assignErrorCode?: string;
} = {}) {
  let policy: DefaultPolicy = structuredClone(initialPolicy);
  let targets = [structuredClone(targetPage0[0]), structuredClone(targetPage1[0])];
  const policyCalls: string[] = [];
  const defaultWrites: unknown[] = [];
  const roleWrites: unknown[] = [];
  const targetPages: number[] = [];

  vi.stubGlobal('fetch', vi.fn(async (req: Request) => {
    const { pathname, searchParams } = new URL(req.url);
    if (pathname === '/api/v1/auth/login') {
      return json({
        status: 'AUTHENTICATED',
        accessToken: 'policy-token',
        refreshToken: 'policy-refresh',
        expiresIn: 900,
        user: { id: 'id_actor', email: 'policy@example.test', firstName: 'Policy', lastName: 'Admin', roles: ['SUPER_ADMIN'] },
      });
    }
    expect(req.headers.get('Authorization')).toBe('Bearer policy-token');
    if (pathname.endsWith('/me/access')) {
      return json({
        privileges: options.privileges ?? ['RBAC:REQUEST_REVIEW', 'RBAC:ROLE_READ', 'RBAC:DEFAULTS_WRITE', 'RBAC:ROLE_WRITE'],
      });
    }
    if (pathname.endsWith('/requests')) {
      return json({ items: [], page: Number(searchParams.get('page') ?? 0), hasMore: false });
    }
    if (pathname.endsWith('/roles')) {
      policyCalls.push(`GET ${pathname}`);
      return options.rolesStatus ? json({ errorCode: 'RBAC_UNAVAILABLE' }, options.rolesStatus) : json(roles);
    }
    if (pathname.endsWith('/defaults') && req.method === 'GET') {
      policyCalls.push(`GET ${pathname}`);
      return options.defaultsStatus ? json({ errorCode: 'RBAC_UNAVAILABLE' }, options.defaultsStatus) : json(policy);
    }
    if (pathname.endsWith('/defaults') && req.method === 'PUT') {
      policyCalls.push(`PUT ${pathname}`);
      const body = await req.json() as components['schemas']['ReplaceDefaults'];
      defaultWrites.push(body);
      if (options.defaultsWriteStatus) {
        if (options.defaultsWriteStatus === 409) {
          policy = { ...policy, revision: 2, selected: ['RBAC:FEATURE_READ', 'RBAC:REQUEST_CREATE', 'SERVICE:READ'] };
        }
        return json({ errorCode: options.defaultsErrorCode ?? 'RBAC_POLICY_CHANGED' }, options.defaultsWriteStatus);
      }
      policy = { ...policy, revision: policy.revision + 1, selected: [...body.privileges] };
      return json(policy);
    }
    if (pathname.endsWith('/role-targets') && req.method === 'GET') {
      const page = Number(searchParams.get('page') ?? 0);
      targetPages.push(page);
      policyCalls.push(`GET ${pathname}?page=${page}`);
      if (options.targetsStatus) return json({ errorCode: 'RBAC_UNAVAILABLE' }, options.targetsStatus);
      return json({ page, hasMore: page === 0, items: page === 0 ? [targets[0]] : [targets[1]] });
    }
    const roleMatch = pathname.match(/\/role-targets\/(id_[^/]+)\/role$/);
    if (roleMatch && req.method === 'PUT') {
      policyCalls.push(`PUT ${pathname}`);
      const body = await req.json() as components['schemas']['AssignRole'];
      roleWrites.push({ ref: roleMatch[1], body });
      if (options.assignStatus) {
        if (options.assignStatus === 409 && (options.assignErrorCode ?? 'RBAC_ROLE_CHANGED') === 'RBAC_ROLE_CHANGED') {
          targets[0] = { ...targets[0], role: 'ADMIN' };
        }
        if (options.assignStatus === 449) {
          targets[0] = { ...targets[0], accountRef: 'id_acct_fresh' };
        }
        return json({ errorCode: options.assignErrorCode ?? 'RBAC_ROLE_CHANGED' }, options.assignStatus);
      }
      targets = targets.map((t) => (t.accountRef === roleMatch[1] ? { ...t, role: body.role } : t));
      return json({ accountRef: roleMatch[1], role: body.role });
    }
    throw new Error(`Unexpected request: ${req.method} ${pathname}`);
  }));

  render(<MemoryRouter initialEntries={['/login']}>
    <App />
    {options.initialPath && <Link to={options.initialPath}>Open direct policy link</Link>}
  </MemoryRouter>);
  fireEvent.change(screen.getByLabelText('Email'), { target: { value: 'policy@example.test' } });
  fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'test-only' } });
  fireEvent.click(screen.getByRole('button', { name: 'Continue' }));
  return { policyCalls, defaultWrites, roleWrites, targetPages };
}

async function openAccessControl() {
  const nav = within(await screen.findByRole('navigation', { name: 'Member navigation' }));
  fireEvent.click(await nav.findByRole('link', { name: 'Access control' }));
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it('shows role catalog and policy actions on Access control, with fixed required defaults and eligible choices on Default privileges', async () => {
  const { defaultWrites } = setup();
  await openAccessControl();

  const catalog = within(await screen.findByRole('region', { name: 'Role catalog' }));
  expect(await catalog.findByText('SUPER_ADMIN')).toBeTruthy();
  expect(catalog.getByText('ADMIN')).toBeTruthy();
  expect(catalog.getByText('END_USER')).toBeTruthy();

  fireEvent.click(screen.getByRole('link', { name: 'Default privileges' }));
  const heading = await screen.findByRole('heading', { name: 'Default privileges', level: 1 });
  await waitFor(() => expect(document.activeElement).toBe(heading));
  expect(screen.getByText(/future/i)).toBeTruthy();

  const featureRead = await screen.findByLabelText(/RBAC:FEATURE_READ/);
  const requestCreate = screen.getByLabelText(/RBAC:REQUEST_CREATE/);
  const serviceRead = screen.getByLabelText(/SERVICE:READ/);
  expect((featureRead as HTMLInputElement).checked).toBe(true);
  expect((featureRead as HTMLInputElement).disabled).toBe(true);
  expect((requestCreate as HTMLInputElement).checked).toBe(true);
  expect((requestCreate as HTMLInputElement).disabled).toBe(true);
  expect((serviceRead as HTMLInputElement).checked).toBe(false);
  expect((serviceRead as HTMLInputElement).disabled).toBe(false);
  expect(screen.queryByText(/RBAC:ROLE_WRITE|AUTH:LOGOUT/)).toBeNull();

  fireEvent.click(serviceRead);
  fireEvent.click(screen.getByRole('button', { name: 'Save default grants' }));
  expect((await screen.findByText(/Saved default privileges \(revision 2\)/i)).getAttribute('role')).toBe('status');
  expect(defaultWrites).toEqual([
    { expectedRevision: 1, privileges: ['RBAC:FEATURE_READ', 'RBAC:REQUEST_CREATE', 'SERVICE:READ'] },
  ]);
});

it('does not overwrite fresher baseline on 409 conflict and refreshes defaults for review', async () => {
  const { defaultWrites } = setup({ defaultsWriteStatus: 409 });
  await openAccessControl();
  fireEvent.click(await screen.findByRole('link', { name: 'Default privileges' }));
  const serviceRead = await screen.findByLabelText(/SERVICE:READ/);
  fireEvent.click(serviceRead);
  fireEvent.click(screen.getByRole('button', { name: 'Save default grants' }));

  expect((await screen.findByRole('alert')).textContent).toMatch(/changed/i);
  expect(await screen.findByText(/revision 2/i)).toBeTruthy();
  expect(defaultWrites).toHaveLength(1);
});

it('uses a paginated masked role-target picker and handles role changes, 409 conflicts, last Super Admin, and 449 expiry safely', async () => {
  const { roleWrites, targetPages } = setup();
  await openAccessControl();
  fireEvent.click(await screen.findByRole('link', { name: 'Assign role' }));
  const heading = await screen.findByRole('heading', { name: 'Assign role', level: 1 });
  await waitFor(() => expect(document.activeElement).toBe(heading));

  expect(await screen.findByText('Account •••• A1B2C3D4')).toBeTruthy();
  expect(screen.queryByText(/policy@example\.test|id_actor/)).toBeNull();
  fireEvent.click(screen.getByRole('button', { name: 'Next page' }));
  expect(await screen.findByText('Account •••• E5F60718')).toBeTruthy();
  fireEvent.click(screen.getByRole('button', { name: 'Previous page' }));
  expect(await screen.findByText('Account •••• A1B2C3D4')).toBeTruthy();

  fireEvent.click(screen.getByRole('button', { name: /Select Account •••• A1B2C3D4/ }));
  const select = await screen.findByLabelText('Role');
  expect(within(select).getAllByRole('option').map((o) => (o as HTMLOptionElement).value)).toEqual([
    'END_USER', 'ADMIN', 'SUPER_ADMIN',
  ]);
  fireEvent.change(select, { target: { value: 'ADMIN' } });
  fireEvent.click(screen.getByRole('button', { name: 'Save role' }));

  expect((await screen.findByText(/Updated role for Account .* to ADMIN/i)).getAttribute('role')).toBe('status');
  expect(roleWrites).toEqual([{ ref: 'id_acct_1', body: { expectedRole: 'END_USER', role: 'ADMIN' } }]);
  expect(targetPages).toEqual([0, 1, 0, 0]);
});

it.each([
  { status: 409, code: 'RBAC_ROLE_CHANGED', pattern: /role changed/i },
  { status: 409, code: 'LAST_ACTIVE_SUPER_ADMIN', pattern: /last active super admin/i },
  { status: 449, code: 'ID_DECRYPTION_FAILED', pattern: /reference expired/i },
  { status: 503, code: 'RBAC_UNAVAILABLE', pattern: /could not confirm/i },
])('recovers safely on role assignment error ($status $code) without unsafe replay', async ({ status, code, pattern }) => {
  const { roleWrites } = setup({ assignStatus: status, assignErrorCode: code });
  await openAccessControl();
  fireEvent.click(await screen.findByRole('link', { name: 'Assign role' }));
  fireEvent.click(await screen.findByRole('button', { name: /Select Account •••• A1B2C3D4/ }));
  fireEvent.change(await screen.findByLabelText('Role'), { target: { value: 'ADMIN' } });
  fireEvent.click(screen.getByRole('button', { name: 'Save role' }));

  expect((await screen.findByRole('alert')).textContent).toMatch(pattern);
  expect(roleWrites).toHaveLength(1);
});

it('denies direct navigation to policy routes for review-only admins without issuing policy API calls', async () => {
  for (const path of ['/admin/access-control/defaults', '/admin/access-control/assign-role']) {
    const direct = setup({ initialPath: path, privileges: ['RBAC:REQUEST_REVIEW', 'RBAC:ROLE_READ'] });
    const nav = within(await screen.findByRole('navigation', { name: 'Member navigation' }));
    fireEvent.click(await nav.findByRole('link', { name: 'Access control' }));
    expect(await screen.findByRole('heading', { name: 'Role catalog' })).toBeTruthy();
    expect(screen.queryByRole('link', { name: 'Default privileges' })).toBeNull();
    expect(screen.queryByRole('link', { name: 'Assign role' })).toBeNull();

    fireEvent.click(screen.getByRole('link', { name: 'Open direct policy link' }));
    expect((await screen.findByRole('alert')).textContent).toMatch(/access denied/i);
    expect(direct.policyCalls).toEqual(['GET /api/v1/rbac/roles']);
    cleanup();
    vi.unstubAllGlobals();
  }
});

it('exposes Access control in the keyboard-operable mobile menu for policy managers', async () => {
  setup({ privileges: ['RBAC:DEFAULTS_WRITE', 'RBAC:ROLE_WRITE'] });
  const toggle = await screen.findByRole('button', { name: 'Menu' });
  const menu = document.getElementById(toggle.getAttribute('aria-controls')!)!;
  expect(menu.hidden).toBe(true);
  fireEvent.click(toggle);
  const mobile = within(menu);
  fireEvent.click(await mobile.findByRole('link', { name: 'Access control' }));
  expect(await screen.findByRole('heading', { name: 'Access control', level: 1 })).toBeTruthy();
  expect(await screen.findByRole('link', { name: 'Default privileges' })).toBeTruthy();
  expect(screen.getByRole('link', { name: 'Assign role' })).toBeTruthy();
});

it('distinguishes unavailable role catalog and role-target picker from empty states', async () => {
  setup({ rolesStatus: 503, targetsStatus: 503 });
  await openAccessControl();
  expect((await screen.findByRole('alert')).textContent).toMatch(/role catalog is unavailable/i);
  fireEvent.click(screen.getByRole('link', { name: 'Assign role' }));
  expect((await screen.findByRole('alert')).textContent).toMatch(/role targets are unavailable/i);
  expect(screen.queryByText(/no eligible accounts/i)).toBeNull();
});
