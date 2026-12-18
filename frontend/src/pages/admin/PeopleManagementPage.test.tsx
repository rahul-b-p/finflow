import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { Link, MemoryRouter, useLocation } from 'react-router-dom';
import { afterEach, expect, it, vi } from 'vitest';
import { App } from '../../App';
import type { components as Admin } from '../../api/generated/admin';
import type { components as Auth } from '../../api/generated/auth';
import type { components as Rbac } from '../../api/generated/rbac';

type DirectorySearch = Admin['schemas']['DirectorySearch'];
type AccountSummary = Admin['schemas']['AccountSummary'];
type DeletionConfirmation = Admin['schemas']['DeletionConfirmation'];

const peoplePath = '/admin/people';
const accountsApi = '/api/v1/admin/accounts';
const searchApi = `${accountsApi}/search`;
const member = {
  accountRef: 'id_managed_member', displayName: 'Avery North', status: 'ACTIVE',
} satisfies AccountSummary;
const otherMember = {
  accountRef: 'id_other_member', displayName: 'Morgan South', status: 'SUSPENDED',
} satisfies AccountSummary;
const memberEmail = 'avery.north@example.test';
const otherEmail = 'morgan.south@example.test';
const details = {
  ...member, role: 'END_USER', revision: 'reviewed-revision', actions: ['SUSPEND', 'DELETE'],
} satisfies Admin['schemas']['AccountDetail'];
const detailsPath = `${peoplePath}/${member.accountRef}`;
const deletePath = `${detailsPath}/delete`;
const detailApi = `${accountsApi}/${member.accountRef}`;
const suspendApi = `${detailApi}/suspend`;
const reinstateApi = `${detailApi}/reinstate`;
const deletionApi = `${detailApi}/deletion`;
const credentials = { email: 'operator@example.test', password: 'test-only' } satisfies Auth['schemas']['LoginRequest'];
const session = {
  status: 'AUTHENTICATED', accessToken: 'people-token', refreshToken: 'people-refresh', tokenType: 'Bearer', expiresIn: 900,
  user: { id: 'id_operator', email: credentials.email, firstName: 'Test', lastName: 'Operator', roles: ['ADMIN'] },
} satisfies Auth['schemas']['AuthSuccessResponse'];
const access = {
  privileges: ['ADMIN:REGISTRATION_READ', 'ADMIN:ACCOUNT_READ', 'ADMIN:ACCOUNT_SUSPEND', 'ADMIN:ACCOUNT_DELETE'],
} satisfies Rbac['schemas']['EffectiveAccess'];

function setup(privileges = access.privileges) {
  let deleted = false;
  let status: AccountSummary['status'] = 'ACTIVE';
  let revision = details.revision;
  const searches: DirectorySearch[] = [];
  const requests: string[] = [];
  const mutations: string[] = [];
  const confirmations: DeletionConfirmation[] = [];
  vi.stubGlobal('fetch', vi.fn(async (request: Request) => {
    const { pathname, search } = new URL(request.url);
    const key = `${request.method} ${pathname}`;
    requests.push(key);
    if (key === 'POST /api/v1/auth/login') {
      expect(await request.json()).toEqual(credentials);
      return Response.json(session);
    }
    if (request.method !== 'GET' && key !== `POST ${searchApi}`) mutations.push(key);
    expect(request.headers.get('Authorization')).toBe(`Bearer ${session.accessToken}`);
    if (key === 'GET /api/v1/rbac/me/access') return Response.json({ privileges });
    if (key === 'GET /api/v1/admin/registrations') {
      return Response.json({ items: [] } satisfies Admin['schemas']['RegistrationPage']);
    }
    if (key === `POST ${searchApi}`) {
      expect(search).toBe('');
      const body = await request.json() as DirectorySearch;
      expect(body.mode === undefined).toBe(body.term === undefined);
      searches.push(body);
      const accounts = [[{ ...member, status }, memberEmail], [otherMember, otherEmail]] as const;
      const term = body.term?.toLowerCase();
      const items = accounts.filter(([account, email]) => {
        if (deleted && account.accountRef === member.accountRef) return false;
        if (body.mode === 'DISPLAY_NAME') return term !== undefined && account.displayName.toLowerCase().includes(term);
        if (body.mode === 'REGISTERED_EMAIL') return email === term;
        return body.mode === undefined;
      }).map(([account]) => account);
      return Response.json({ items } satisfies Admin['schemas']['AccountPage']);
    }
    if (key === `GET ${detailApi}` && !deleted) {
      return Response.json({
        ...details,
        status,
        revision,
        actions: status === 'ACTIVE' ? ['SUSPEND', 'DELETE'] : ['REINSTATE', 'DELETE'],
      } satisfies Admin['schemas']['AccountDetail']);
    }
    if (key === `POST ${suspendApi}`) {
      const body = await request.json() as Admin['schemas']['ExpectedRevision'];
      expect(body.expectedRevision).toBe(revision);
      status = 'SUSPENDED';
      revision = 'suspended-revision';
      return Response.json({
        ...details, status, revision, actions: ['REINSTATE', 'DELETE'],
      } satisfies Admin['schemas']['AccountDetail']);
    }
    if (key === `POST ${reinstateApi}`) {
      const body = await request.json() as Admin['schemas']['ExpectedRevision'];
      expect(body.expectedRevision).toBe(revision);
      status = 'ACTIVE';
      revision = 'reinstated-revision';
      return Response.json({
        ...details, status, revision, actions: ['SUSPEND', 'DELETE'],
      } satisfies Admin['schemas']['AccountDetail']);
    }
    if (key === `POST ${deletionApi}`) {
      confirmations.push(await request.json() as DeletionConfirmation);
      deleted = true;
      return new Response(null, { status: 204 });
    }
    throw new Error(`Unexpected request: ${key}`);
  }));
  return { searches, requests, mutations, confirmations };
}

function EntryPoint({ to }: { to: string }) {
  const { pathname, search } = useLocation();
  return <>
    <Link to={to}>Open test entry point</Link>
    <output aria-label="Current route">{pathname}{search}</output>
  </>;
}

function currentRoute() {
  return screen.getByLabelText('Current route').textContent;
}

async function enter(path = peoplePath) {
  render(<MemoryRouter initialEntries={['/login']}><App /><EntryPoint to={path} /></MemoryRouter>);
  fireEvent.change(screen.getByLabelText('Email'), { target: { value: credentials.email } });
  fireEvent.change(screen.getByLabelText('Password'), { target: { value: credentials.password } });
  fireEvent.click(screen.getByRole('button', { name: 'Continue' }));
  await screen.findByRole('heading', { name: 'Financial overview' });
  fireEvent.click(screen.getByRole('link', { name: 'Open test entry point' }));
  expect(currentRoute()).toBe(path);
}

function main() {
  return within(screen.getByRole('main'));
}

async function directory() {
  await main().findByRole('heading', { name: 'People', level: 1 });
  return within(await main().findByRole('region', { name: 'User directory' }));
}

function submitSearch(view: ReturnType<typeof within>, term: string) {
  fireEvent.change(view.getByLabelText('Search users'), { target: { value: term } });
  fireEvent.click(view.getByRole('button', { name: 'Search' }));
}

function pressEnter(control: HTMLElement) {
  expect(control.matches('a[href], button:enabled')).toBe(true);
  expect(control.tabIndex).toBeGreaterThanOrEqual(0);
  control.focus();
  expect(document.activeElement).toBe(control);
  // jsdom dispatches key events but does not perform native Enter activation.
  if (fireEvent.keyDown(control, { key: 'Enter', code: 'Enter' })) fireEvent.click(control);
  fireEvent.keyUp(control, { key: 'Enter', code: 'Enter' });
}

async function expectConfirmation() {
  const heading = await main().findByRole('heading', { name: 'Delete account', level: 1 });
  await main().findByText(member.displayName);
  expect(main().getByText(/remov(?:e|es|ing).{0,50}access|(?:lose|loses|losing).{0,20}access|(?:can no longer|will not be able to) sign in/i)).toBeTruthy();
  await waitFor(() => expect(document.activeElement).toBe(heading));
  return main().getByRole('button', { name: 'Confirm deletion' });
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it('uses a labeled directory and semantic status list, then opens account details from Manage by keyboard', async () => {
  const { requests, mutations } = setup();
  await enter();
  const view = await directory();
  expect(main().getByRole('heading', { name: 'Registration queue' })).toBeTruthy();
  const search = view.getByLabelText('Search users');
  expect(search.matches('input')).toBe(true);
  expect(search.tabIndex).toBeGreaterThanOrEqual(0);
  expect(view.getByRole('button', { name: 'Search' })).toBeTruthy();
  const rows = within(await view.findByRole('list')).getAllByRole('listitem');
  const memberRow = rows.find((row) => within(row).queryByText(member.displayName));
  const otherRow = rows.find((row) => within(row).queryByText(otherMember.displayName));
  expect(memberRow).toBeDefined();
  expect(otherRow).toBeDefined();
  expect(within(memberRow!).getByText(/^Active$/i)).toBeTruthy();
  expect(within(otherRow!).getByText(/^Suspended$/i)).toBeTruthy();
  const manage = within(memberRow!).getByRole('link', { name: /^Manage\b/i });
  expect(manage.getAttribute('href')).toBe(detailsPath);
  pressEnter(manage);

  expect(currentRoute()).toBe(detailsPath);
  const heading = await main().findByRole('heading', { name: 'Account details', level: 1 });
  await main().findByText(member.displayName);
  expect(main().getByText(/^Active$/i)).toBeTruthy();
  expect(main().getByText(/\bend[_ ]user\b/i)).toBeTruthy();
  expect(main().getByRole('button', { name: 'Suspend account' })).toBeTruthy();
  expect(main().queryByRole('button', { name: 'Reinstate account' })).toBeNull();
  expect(main().getByRole('link', { name: 'Delete account' }).getAttribute('href')).toBe(deletePath);
  await waitFor(() => expect(document.activeElement).toBe(heading));
  expect(requests).toContain(`GET ${detailApi}`);
  expect(mutations).toEqual([]);
});

it('submits a partial display-name search and shows only matching accounts', async () => {
  const { searches } = setup();
  await enter();
  const view = await directory();
  await view.findByText(otherMember.displayName);
  submitSearch(view, 'vErY');

  await waitFor(() => {
    expect(view.queryByText(otherMember.displayName)).toBeNull();
    expect(view.getByText(member.displayName)).toBeTruthy();
  });
  expect(searches.at(-1)).toMatchObject({ mode: 'DISPLAY_NAME', term: expect.stringMatching(/^very$/i) });
  expect(currentRoute()).toBe(peoplePath);
});

it('requires an exact registered email and clears a no-match state back to the unfiltered list', async () => {
  const { searches } = setup();
  await enter();
  const view = await directory();
  await view.findByText(otherMember.displayName);
  submitSearch(view, memberEmail);
  await waitFor(() => {
    expect(view.queryByText(otherMember.displayName)).toBeNull();
    expect(view.getByText(member.displayName)).toBeTruthy();
  });
  expect(searches.at(-1)).toMatchObject({ mode: 'REGISTERED_EMAIL', term: memberEmail });
  expect(view.queryByText(memberEmail)).toBeNull();
  expect(currentRoute()).toBe(peoplePath);

  const nonMatchingEmail = memberEmail.slice(1); // A valid-looking suffix, not the registered address.
  submitSearch(view, nonMatchingEmail);
  await view.findByText(/^No matching users\.?$/i);
  expect(searches.at(-1)).toMatchObject({ mode: 'REGISTERED_EMAIL', term: nonMatchingEmail });
  expect(view.queryByRole('link', { name: /^Manage\b/i })).toBeNull();
  expect(view.queryByRole('alert')).toBeNull();
  expect(currentRoute()).toBe(peoplePath);

  pressEnter(view.getByRole('button', { name: 'Clear search' }));
  await view.findByText(otherMember.displayName);
  expect(view.getByText(member.displayName)).toBeTruthy();
  expect(view.getByLabelText('Search users')).toHaveProperty('value', '');
  expect(view.queryByText(/^No matching users\.?$/i)).toBeNull();
  expect(searches.at(-1)).not.toHaveProperty('mode');
  expect(searches.at(-1)).not.toHaveProperty('term');
  expect(searches.at(-1)).not.toHaveProperty('cursor');
});

it('keeps the account without a mutation and restores focus to the Delete account link on cancel', async () => {
  const { mutations } = setup();
  await enter(detailsPath);
  pressEnter(await main().findByRole('link', { name: 'Delete account' }));
  expect(currentRoute()).toBe(deletePath);
  await expectConfirmation();
  expect(mutations).toEqual([]);

  const keep = main().queryByRole('link', { name: 'Keep account' }) ??
    main().getByRole('button', { name: 'Keep account' });
  pressEnter(keep);
  expect(currentRoute()).toBe(detailsPath);
  await main().findByText(member.displayName);
  expect(main().getByText(/^Active$/i)).toBeTruthy();
  const deleteLink = await main().findByRole('link', { name: 'Delete account' });
  await waitFor(() => expect(document.activeElement).toBe(deleteLink));
  expect(mutations).toEqual([]);
});

it('sends the reviewed revision only on explicit deletion confirmation and refreshes People', async () => {
  const { requests, mutations, confirmations } = setup();
  await enter(deletePath);
  const confirm = await expectConfirmation();
  expect(requests).toContain(`GET ${detailApi}`);
  expect(mutations).toEqual([]);

  pressEnter(confirm);
  const view = await directory();
  await view.findByText(otherMember.displayName);
  expect(currentRoute()).toBe(peoplePath);
  expect(view.queryByText(member.displayName)).toBeNull();
  expect(mutations).toEqual([`POST ${deletionApi}`]);
  expect(confirmations).toEqual([{ confirmed: true, expectedRevision: details.revision }]);
  expect(requests.lastIndexOf(`POST ${searchApi}`)).toBeGreaterThan(requests.indexOf(`POST ${deletionApi}`));
  const heading = main().getByRole('heading', { name: 'People', level: 1 });
  await waitFor(() => {
    const feedback = main().queryAllByRole('status').filter((status) => /\bdeleted\b/i.test(status.textContent ?? ''));
    expect([heading, ...feedback]).toContain(document.activeElement);
  });
});

it('suspends and reinstates an account using reviewed revisions and gates People panels independently', async () => {
  const { mutations } = setup(['ADMIN:ACCOUNT_READ', 'ADMIN:ACCOUNT_SUSPEND', 'ADMIN:ACCOUNT_REINSTATE']);
  await enter();
  const view = await directory();
  await view.findByText(member.displayName);
  expect(main().queryByRole('heading', { name: 'Registration queue' })).toBeNull();
  pressEnter(within(view.getAllByRole('listitem')[0]).getByRole('link', { name: /^Manage\b/i }));

  await main().findByRole('heading', { name: 'Account details', level: 1 });
  expect(main().queryByRole('link', { name: 'Delete account' })).toBeNull();
  fireEvent.click(await main().findByRole('button', { name: 'Suspend account' }));
  await main().findByText(/^Suspended$/i);
  expect(main().queryByRole('button', { name: 'Suspend account' })).toBeNull();
  fireEvent.click(await main().findByRole('button', { name: 'Reinstate account' }));
  await main().findByText(/^Active$/i);
  expect(mutations).toEqual([`POST ${suspendApi}`, `POST ${reinstateApi}`]);
});
