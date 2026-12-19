import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { Link, MemoryRouter, useLocation } from 'react-router-dom';
import { afterEach, expect, it, vi } from 'vitest';
import { App } from '../../App';
import { LoginPage } from './LoginPage';
import type { components } from '../../api/generated/auth';
import { AuthProvider, useAuth } from '../../context/AuthContext';

const credentials = { email: 'member@example.test', password: 'test-only' };
const opaqueId = 'id_v1_d83fa9b7e12f840c8b';
const authenticated = {
  status: 'AUTHENTICATED',
  accessToken: 'test-access',
  refreshToken: 'test-refresh',
  tokenType: 'Bearer',
  expiresIn: 900,
  user: { id: opaqueId, email: credentials.email, firstName: 'Test', lastName: 'Member', roles: ['END_USER'] },
} satisfies components['schemas']['AuthSuccessResponse'];

function NavigationProbe() {
  return (
    <>
      <output aria-label="Current path">{useLocation().pathname}</output>
      <Link to="/">Open protected overview</Link>
    </>
  );
}

function SessionProbe() {
  const { state } = useAuth();
  return <output aria-label="Session profile ID">{state.kind === 'signed-in' ? state.session.user.id : ''}</output>;
}

function openApp(path = '/login') {
  render(
    <MemoryRouter initialEntries={[path]}>
      <App />
      <NavigationProbe />
    </MemoryRouter>,
  );
}

function mockLogin(status: number, body: object) {
  const fetch = vi.fn(async (request: Request) => {
    if (new URL(request.url).pathname === '/api/v1/rbac/me/access') return Response.json({ privileges: [] });
    return new Response(JSON.stringify(body), {
      status,
      headers: { 'Content-Type': status === 200 ? 'application/json' : 'application/problem+json' },
    });
  });
  vi.stubGlobal('fetch', fetch);
  return fetch;
}

function submitLogin(email = credentials.email, password = credentials.password) {
  fireEvent.change(screen.getByLabelText('Email'), { target: { value: email } });
  fireEvent.change(screen.getByLabelText('Password'), { target: { value: password } });
  fireEvent.click(screen.getByRole('button', { name: 'Continue' }));
}

async function expectProtectedNavigationDenied() {
  expect(screen.getByLabelText('Current path').textContent).toBe('/login');
  fireEvent.click(screen.getByRole('link', { name: 'Open protected overview' }));
  expect(await screen.findByRole('heading', { name: 'Welcome back' })).toBeTruthy();
  expect(screen.getByLabelText('Current path').textContent).toBe('/login');
  expect(screen.queryByRole('heading', { name: 'Financial overview' })).toBeNull();
}

function problem(status: number, code: string, title: string, detail: string) {
  return { status, code, type: `https://finflow.internal/errors/${code.toLowerCase().replaceAll('_', '-')}`, title, detail };
}

function expectLoginRequest(fetch: ReturnType<typeof mockLogin>, requestCount = 1) {
  expect(fetch).toHaveBeenCalledTimes(requestCount);
  const [request] = fetch.mock.calls[0];
  expect(request.method).toBe('POST');
  expect(new URL(request.url).pathname).toBe('/api/v1/auth/login');
  return request;
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it('redirects a protected entry to login, then opens the overview for an active user', async () => {
  const fetch = mockLogin(200, authenticated);
  openApp('/');

  expect(await screen.findByRole('heading', { name: 'Welcome back' })).toBeTruthy();
  expect(screen.getByLabelText('Current path').textContent).toBe('/login');
  expect(screen.queryByRole('heading', { name: 'Financial overview' })).toBeNull();
  expect(fetch).not.toHaveBeenCalled();

  submitLogin();

  expect(await screen.findByRole('heading', { name: 'Financial overview' })).toBeTruthy();
  expect(screen.getByLabelText('Current path').textContent).toBe('/');
  await waitFor(() => expect(fetch).toHaveBeenCalledTimes(2));
  expect(await expectLoginRequest(fetch, 2).json()).toEqual(credentials);
  expect(new URL(fetch.mock.calls[1][0].url).pathname).toBe('/api/v1/rbac/me/access');
});

it.each([
  ['PENDING_APPROVAL', 'This account is awaiting administrator approval. You can sign in once it is approved.'],
  ['REJECTED', 'This account cannot sign in. Contact your administrator for help.'],
  ['SUSPENDED', 'This account cannot sign in. Contact your administrator for help.'],
])('denies protected navigation for a %s account', async (status, message) => {
  const fetch = mockLogin(403, problem(403, `ACCOUNT_${status}`, 'Forbidden', `Account status: ${status}`));
  openApp();
  submitLogin();

  expect((await screen.findByRole('alert')).textContent).toBe(message);
  await expectProtectedNavigationDenied();
  expectLoginRequest(fetch);
});

it.each([
  { scenario: 'an unknown email', email: 'unknown@example.test', password: credentials.password, detail: 'No account matches this email.' },
  { scenario: 'an incorrect password', email: credentials.email, password: 'wrong-password', detail: 'Password does not match this account.' },
])('shows the same generic credential error for $scenario', async ({ email, password, detail }) => {
  const fetch = mockLogin(401, problem(401, 'INVALID_CREDENTIALS', 'Unauthorized', detail));
  openApp();
  submitLogin(email, password);

  expect((await screen.findByRole('alert')).textContent).toBe('The email or password is incorrect.');
  await expectProtectedNavigationDenied();
  expect(await expectLoginRequest(fetch).json()).toEqual({ email, password });
});

it('preserves the opaque profile ID exactly in the signed-in session', async () => {
  mockLogin(200, authenticated);
  render(
    <MemoryRouter initialEntries={['/login']}>
      <AuthProvider>
        <LoginPage />
        <SessionProbe />
      </AuthProvider>
    </MemoryRouter>,
  );
  expect(screen.getByLabelText('Session profile ID').textContent).toBe('');

  submitLogin();

  const profileId = await screen.findByText(opaqueId, { exact: true });
  expect(profileId).toBe(screen.getByLabelText('Session profile ID'));
});

it('does not unlock the overview if a success payload contains a raw profile UUID', async () => {
  const fetch = mockLogin(200, {
    ...authenticated,
    user: { ...authenticated.user, id: 'd7351357-e713-4065-9ab1-2cd3fc6dab6f' },
  });
  openApp();
  submitLogin();

  expect((await screen.findByRole('alert')).textContent).toBe('Sign-in is unavailable right now. Try again shortly.');
  await expectProtectedNavigationDenied();
  expectLoginRequest(fetch);
});
