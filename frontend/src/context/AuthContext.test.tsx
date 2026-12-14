import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import { apiClient } from '../api/apiClient';
import type { components } from '../api/generated/auth';
import { AuthProvider, useAuth } from './AuthContext';

const authenticated: components['schemas']['AuthSuccessResponse'] = {
  status: 'AUTHENTICATED',
  accessToken: 'initial-access',
  refreshToken: 'ff_ref_initial',
  tokenType: 'Bearer',
  expiresIn: 900,
  user: {
    id: 'id_v1_member',
    email: 'member@example.test',
    firstName: 'Test',
    lastName: 'Member',
    roles: ['END_USER'],
  },
};

function Harness() {
  const { state, acceptSignIn, logout } = useAuth();
  return (
    <div>
      <output aria-label="Auth kind">{state.kind}</output>
      <output aria-label="Access token">{state.kind === 'signed-in' ? state.session.accessToken : ''}</output>
      <button type="button" onClick={() => acceptSignIn(authenticated)}>Sign in</button>
      <button type="button" onClick={() => void apiClient.POST('/api/v1/auth/mfa/setup')}>Protected call</button>
      <button type="button" onClick={() => void logout()}>Log out on all devices</button>
    </div>
  );
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

it('updates session tokens on refresh and clears local state when refresh is rejected', async () => {
  let refreshStatus = 200;
  let forceProtected401 = false;
  const fetch = vi.fn(async (request: Request) => {
    const path = new URL(request.url).pathname;
    if (path === '/api/v1/auth/refresh') {
      if (refreshStatus === 401) {
        return Response.json({ status: 401 }, { status: 401 });
      }
      return Response.json({
        accessToken: 'rotated-access',
        refreshToken: 'ff_ref_rotated',
        tokenType: 'Bearer',
        expiresIn: 900,
      }, { status: 200 });
    }
    if (path === '/api/v1/auth/mfa/setup') {
      if (!forceProtected401 && request.headers.get('Authorization') === 'Bearer rotated-access') {
        return Response.json({ secret: 'ABC', qrCodeUri: 'otpauth://totp/FinFlow:test' }, { status: 200 });
      }
      return Response.json({ status: 401 }, { status: 401 });
    }
    throw new Error(`Unexpected request: ${path}`);
  });
  vi.stubGlobal('fetch', fetch);

  render(<AuthProvider><Harness /></AuthProvider>);
  fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));
  expect(screen.getByLabelText('Auth kind').textContent).toBe('signed-in');
  expect(screen.getByLabelText('Access token').textContent).toBe('initial-access');

  await act(async () => {
    fireEvent.click(screen.getByRole('button', { name: 'Protected call' }));
  });
  await waitFor(() => expect(screen.getByLabelText('Access token').textContent).toBe('rotated-access'));
  expect(localStorage.length).toBe(0);
  expect(sessionStorage.length).toBe(0);

  forceProtected401 = true;
  refreshStatus = 401;
  await act(async () => {
    fireEvent.click(screen.getByRole('button', { name: 'Protected call' }));
  });
  await waitFor(() => expect(screen.getByLabelText('Auth kind').textContent).toBe('signed-out'));
});

it('calls /api/v1/auth/logout and clears local session state even if remote revocation returns 401', async () => {
  const fetch = vi.fn(async (request: Request) => {
    expect(new URL(request.url).pathname).toBe('/api/v1/auth/logout');
    expect(request.headers.get('Authorization')).toBe('Bearer initial-access');
    return Response.json({ status: 401 }, { status: 401 });
  });
  vi.stubGlobal('fetch', fetch);

  render(<AuthProvider><Harness /></AuthProvider>);
  fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));
  expect(screen.getByLabelText('Auth kind').textContent).toBe('signed-in');

  await act(async () => {
    fireEvent.click(screen.getByRole('button', { name: 'Log out on all devices' }));
  });
  expect(screen.getByLabelText('Auth kind').textContent).toBe('signed-out');
  expect(fetch).toHaveBeenCalledOnce();
});
