import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { Link, MemoryRouter, useLocation } from 'react-router-dom';
import { afterEach, expect, it, vi } from 'vitest';
import { App } from '../../App';
import type { components as Admin } from '../../api/generated/admin';
import type { components as Auth } from '../../api/generated/auth';
import type { components as Rbac } from '../../api/generated/rbac';

const accountRef = 'id_admin_account_target';
const roleTargetRef = 'id_rbac_role_target';
const pickerOtherRef = 'id_rbac_picker_other';

const credentials = { email: 'operator@example.test', password: 'test-only' } satisfies Auth['schemas']['LoginRequest'];
const session = {
  status: 'AUTHENTICATED',
  accessToken: 'handoff-token',
  refreshToken: 'handoff-refresh',
  tokenType: 'Bearer',
  expiresIn: 900,
  user: { id: 'id_operator', email: credentials.email, firstName: 'Role', lastName: 'Operator', roles: ['SUPER_ADMIN'] },
} satisfies Auth['schemas']['AuthSuccessResponse'];

const accountDetail: Admin['schemas']['AccountDetail'] = {
  accountRef,
  displayName: 'Casey Morgan',
  status: 'ACTIVE',
  role: 'END_USER',
  revision: '3',
  actions: ['SUSPEND', 'DELETE', 'EDIT_ROLE'],
  roleTargetRef,
};

function EntryPoint({ to }: { to: string }) {
  const { pathname } = useLocation();
  return <>
    <Link to={to}>Open route</Link>
    <output aria-label="Current route">{pathname}</output>
  </>;
}

function setup({
  privileges = ['ADMIN:ACCOUNT_READ', 'RBAC:ROLE_WRITE', 'RBAC:ROLE_READ', 'RBAC:REQUEST_REVIEW'],
  rejectRolePut449 = false,
}: {
  privileges?: string[];
  rejectRolePut449?: boolean;
} = {}) {
  const roleWrites: Array<{ ref: string; body: Rbac['schemas']['AssignRole'] }> = [];
  let targetRole: Rbac['schemas']['RoleName'] = 'END_USER';

  vi.stubGlobal('fetch', vi.fn(async (request: Request) => {
    const { pathname } = new URL(request.url);
    const key = `${request.method} ${pathname}`;
    if (key === 'POST /api/v1/auth/login') return Response.json(session);
    expect(request.headers.get('Authorization')).toBe(`Bearer ${session.accessToken}`);
    if (key === 'GET /api/v1/rbac/me/access') return Response.json({ privileges } satisfies Rbac['schemas']['EffectiveAccess']);
    if (key === `GET /api/v1/admin/accounts/${accountRef}`) {
      return Response.json({ ...accountDetail, role: targetRole } satisfies Admin['schemas']['AccountDetail']);
    }
    if (key === 'GET /api/v1/rbac/role-targets') {
      return Response.json({
        page: 0,
        hasMore: false,
        items: [{
          accountRef: pickerOtherRef,
          role: 'END_USER',
          accountLabel: 'Account •••• A1B2C3D4',
          allowedRoles: ['END_USER', 'ADMIN', 'SUPER_ADMIN'],
        }],
      } satisfies Rbac['schemas']['RoleTargetPage']);
    }
    const roleMatch = pathname.match(/^\/api\/v1\/rbac\/role-targets\/([^/]+)\/role$/);
    if (roleMatch && request.method === 'PUT') {
      const body = await request.json() as Rbac['schemas']['AssignRole'];
      roleWrites.push({ ref: roleMatch[1], body });
      if (rejectRolePut449 || roleMatch[1] === accountRef) {
        return Response.json({ errorCode: 'ID_DECRYPTION_FAILED' }, { status: 449 });
      }
      targetRole = body.role;
      return Response.json({ accountRef: roleMatch[1], role: body.role } satisfies Rbac['schemas']['RoleAssignment']);
    }
    if (key === 'GET /api/v1/rbac/requests') {
      return Response.json({ page: 0, hasMore: false, items: [] } satisfies Rbac['schemas']['QueuePage']);
    }
    if (key === 'GET /api/v1/rbac/roles') {
      return Response.json([{ role: 'END_USER', description: 'Member' }] satisfies Rbac['schemas']['RoleSummary'][]);
    }
    throw new Error(`Unexpected request: ${key}`);
  }));

  return { roleWrites };
}

async function enter(path: string) {
  render(<MemoryRouter initialEntries={['/login']}><App /><EntryPoint to={path} /></MemoryRouter>);
  fireEvent.change(screen.getByLabelText('Email'), { target: { value: credentials.email } });
  fireEvent.change(screen.getByLabelText('Password'), { target: { value: credentials.password } });
  fireEvent.click(screen.getByRole('button', { name: 'Continue' }));
  await screen.findByRole('heading', { name: 'Financial overview' });
  fireEvent.click(screen.getByRole('link', { name: 'Open route' }));
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it('hands off from Account details Edit role to Assign role using the RBAC target reference', async () => {
  const { roleWrites } = setup();
  await enter(`/admin/people/${accountRef}`);

  const editRoleLink = await screen.findByRole('link', { name: 'Edit role' });
  expect(editRoleLink.getAttribute('href')).toBe('/admin/access-control/assign-role');
  fireEvent.click(editRoleLink);

  expect(screen.getByLabelText('Current route').textContent).toBe('/admin/access-control/assign-role');
  await screen.findByRole('heading', { name: 'Assign role', level: 1 });
  const roleSelect = await screen.findByLabelText('Role');
  expect((roleSelect as HTMLSelectElement).value).toBe('END_USER');
  fireEvent.change(roleSelect, { target: { value: 'ADMIN' } });
  fireEvent.click(screen.getByRole('button', { name: 'Save role' }));

  await screen.findByText(/Updated role .* to ADMIN/i);
  expect(roleWrites).toEqual([{ ref: roleTargetRef, body: { expectedRole: 'END_USER', role: 'ADMIN' } }]);
});

it('retains the standalone picker fallback and drops stale or wrong-purpose references on 449', async () => {
  const { roleWrites } = setup({ rejectRolePut449: true });
  await enter('/admin/access-control/assign-role');

  await screen.findByRole('heading', { name: 'Assign role', level: 1 });
  fireEvent.click(await screen.findByRole('button', { name: /Select Account •••• A1B2C3D4/i }));
  fireEvent.change(await screen.findByLabelText('Role'), { target: { value: 'ADMIN' } });
  fireEvent.click(screen.getByRole('button', { name: 'Save role' }));

  await waitFor(() => expect(roleWrites).toHaveLength(1));
  expect((await screen.findByRole('alert')).textContent).toMatch(/expired|select the account again/i);
  expect(screen.queryByRole('button', { name: 'Save role' })).toBeNull();
});

it('denies default editor and role assignment routes when privileges are missing', async () => {
  setup({ privileges: ['ADMIN:ACCOUNT_READ', 'RBAC:REQUEST_REVIEW', 'RBAC:ROLE_READ'] });
  await enter('/admin/access-control/defaults');

  await screen.findByRole('heading', { name: 'Access denied' });
  const nav = within(screen.getByRole('navigation', { name: 'Admin navigation' }));
  expect(nav.getByRole('link', { name: 'Access control' })).toBeTruthy();

  fireEvent.click(nav.getByRole('link', { name: 'Access control' }));
  await screen.findByRole('heading', { name: 'Access control', level: 1 });
  expect(screen.queryByRole('link', { name: 'Default privileges' })).toBeNull();
  expect(screen.queryByRole('link', { name: 'Assign role' })).toBeNull();
});
