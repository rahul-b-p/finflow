import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter, useLocation } from 'react-router-dom';
import { afterEach, expect, it, vi } from 'vitest';
import { App } from './App';

function CurrentPath() {
  return <output aria-label="Current path">{useLocation().pathname}</output>;
}

function openApp(path = '/') {
  render(<MemoryRouter initialEntries={[path]}><App /><CurrentPath /></MemoryRouter>);
}

function mockLogin(body: object, status = 200) {
  return vi.fn(async (request: Request) => {
    expect(new URL(request.url).pathname).toBe('/api/v1/auth/login');
    expect(request.method).toBe('POST');
    expect(await request.json()).toEqual({ email: 'member@example.test', password: 'test-only' });
    return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
  });
}

function submit() {
  fireEvent.change(screen.getByLabelText('Email'), { target: { value: 'member@example.test' } });
  fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'test-only' } });
  fireEvent.click(screen.getByRole('button', { name: 'Continue' }));
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it.each(['/', '/mfa', '/account/mfa'])('requires sign-in before opening %s directly', async (path) => {
  openApp(path);
  expect(await screen.findByRole('heading', { name: 'Welcome back' })).toBeTruthy();
  expect(screen.queryByRole('heading', { name: 'Financial overview' })).toBeNull();
});

it('opens the overview after authenticated login and can leave the tab session', async () => {
  const fetch = mockLogin({ status: 'AUTHENTICATED', accessToken: 'test-token', refreshToken: 'test-refresh', tokenType: 'Bearer', expiresIn: 900, user: { id: 'id_test-only', email: 'member@example.test', firstName: 'Test', lastName: 'Member', roles: [] } });
  vi.stubGlobal('fetch', fetch);
  openApp('/login');
  submit();
  expect(await screen.findByRole('heading', { name: 'Financial overview' })).toBeTruthy();
  expect(fetch).toHaveBeenCalledOnce();
  fireEvent.click(screen.getByRole('link', { name: 'Manage multi-factor authentication' }));
  expect(await screen.findByRole('heading', { name: 'Set up authenticator' })).toBeTruthy();
  expect(screen.getByLabelText('Current path').textContent).toBe('/account/mfa');
  expect(fetch).toHaveBeenCalledOnce();
  fireEvent.click(screen.getByRole('link', { name: 'Back to overview' }));
  fireEvent.click(screen.getByRole('button', { name: 'Sign out of this tab' }));
  expect(await screen.findByRole('heading', { name: 'Welcome back' })).toBeTruthy();
});

it('opens /mfa and keeps the overview locked while verification is pending', async () => {
  const fetch = mockLogin({ status: 'MFA_REQUIRED', mfaToken: 'test-challenge', expiresIn: 300 });
  vi.stubGlobal('fetch', fetch);
  openApp('/login');
  submit();
  expect(await screen.findByRole('heading', { name: 'Verify your identity' })).toBeTruthy();
  expect(screen.getByLabelText('Current path').textContent).toBe('/mfa');
  expect(screen.getByLabelText('Authenticator code')).toBeTruthy();
  expect(screen.queryByRole('heading', { name: 'Financial overview' })).toBeNull();
  expect(fetch).toHaveBeenCalledOnce();
});

it.each([
  [401, {}, /email or password is incorrect/],
  [403, {}, /account cannot sign in/],
])('keeps the overview locked after an unsuccessful login (%s)', async (status, body, message) => {
  vi.stubGlobal('fetch', mockLogin(body, status));
  openApp('/login');
  submit();
  expect((await screen.findByRole('alert')).textContent).toMatch(message);
  expect(screen.queryByRole('heading', { name: 'Financial overview' })).toBeNull();
});

it('offers a way home from an unknown route', () => {
  openApp('/missing');
  expect(screen.getByRole('heading', { name: 'Page not found' })).toBeTruthy();
  expect(screen.getByRole('link', { name: 'Back to FinFlow' }).getAttribute('href')).toBe('/');
});
