import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, expect, it, vi } from 'vitest';
import { App } from './App';

function openApp(path = '/') {
  render(<MemoryRouter initialEntries={[path]}><App /></MemoryRouter>);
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

it('requires sign-in before showing the overview', async () => {
  openApp();
  expect(await screen.findByRole('heading', { name: 'Welcome back' })).toBeTruthy();
  expect(screen.queryByRole('heading', { name: 'Financial overview' })).toBeNull();
});

it('opens the overview after authenticated login and can leave the tab session', async () => {
  const fetch = mockLogin({ status: 'AUTHENTICATED', accessToken: 'test-token', expiresIn: 900, user: { firstName: 'Test', lastName: 'Member' } });
  vi.stubGlobal('fetch', fetch);
  openApp('/login');
  submit();
  expect(await screen.findByRole('heading', { name: 'Financial overview' })).toBeTruthy();
  expect(fetch).toHaveBeenCalledOnce();
  fireEvent.click(screen.getByRole('button', { name: 'Sign out of this tab' }));
  expect(await screen.findByRole('heading', { name: 'Welcome back' })).toBeTruthy();
});

it.each([
  [200, { status: 'MFA_REQUIRED', mfaToken: 'test-challenge' }, /requires an authenticator code/],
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
