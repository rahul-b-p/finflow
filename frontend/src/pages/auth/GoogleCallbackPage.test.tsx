import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { Link, MemoryRouter, useLocation } from 'react-router-dom';
import { afterEach, expect, it, vi } from 'vitest';
import { App } from '../../App';
import { apiClient } from '../../api/apiClient';
import type { components } from '../../api/generated/auth';

const startPath = '/api/v1/auth/oauth2/google';
const callbackApiPath = '/api/v1/auth/oauth2/google/callback';
const callbackPagePath = '/oauth2/google/callback';
const verifyPath = '/api/v1/auth/mfa/verify';
const callback = { code: 'test-google+code/=', state: 'test-google-state' } satisfies components['schemas']['OAuth2CallbackRequest'];
const callbackEntry = `${callbackPagePath}?${new URLSearchParams(callback)}`;
const authenticated: components['schemas']['AuthSuccessResponse'] = {
  status: 'AUTHENTICATED',
  accessToken: 'test-access',
  refreshToken: 'test-refresh',
  tokenType: 'Bearer',
  expiresIn: 900,
  user: { id: 'id_test-google-member', email: 'google-member@example.test', firstName: 'Test', lastName: 'Member', roles: ['END_USER'] },
};
const pending: components['schemas']['RegistrationResponse'] = {
  status: 'PENDING_APPROVAL', message: 'Your account is awaiting administrator approval.',
};
const challenge: components['schemas']['MfaChallengeResponse'] = {
  status: 'MFA_REQUIRED', mfaToken: 'test-google-mfa-challenge', expiresIn: 300,
};
const overview = { name: 'Financial overview' };

function NavigationProbe() {
  return (
    <>
      <output aria-label="Current path">{useLocation().pathname}</output>
      <Link to="/">Open protected overview</Link>
    </>
  );
}

function openApp(entry: string) {
  render(<MemoryRouter initialEntries={[entry]}><App /><NavigationProbe /></MemoryRouter>);
}

function mockApi(responses: Record<string, Response | Promise<Response>> = {}) {
  const fetch = vi.fn(async (request: Request) => {
    const path = new URL(request.url).pathname;
    const response = responses[path];
    if (!response) throw new Error(`Unexpected request: ${request.method} ${path}`);
    return response;
  });
  vi.stubGlobal('fetch', fetch);
  return fetch;
}

function deferResponse() {
  let resolve!: (response: Response) => void;
  const response = new Promise<Response>((finish) => { resolve = finish; });
  return { response, resolve };
}

function expectSignedOut() {
  expect(screen.queryByRole('heading', overview)).toBeNull();
}

async function expectProtectedRouteBlocked(redirect: '/login' | '/mfa') {
  fireEvent.click(screen.getByRole('link', { name: 'Open protected overview' }));
  await waitFor(() => expect(screen.getByLabelText('Current path').textContent).toBe(redirect));
  expectSignedOut();
}

async function expectCallbackPost(request: Request) {
  expect(request.method).toBe('POST');
  expect(request.url).toBe(new URL(callbackApiPath, window.location.origin).href);
  expect(request.headers.has('Authorization')).toBe(false);
  // The browser sends the HttpOnly binding; the page only supplies code and state.
  expect(['same-origin', 'include']).toContain(request.credentials);
  expect(request.headers.has('Cookie')).toBe(false);
  expect(await request.json()).toEqual(callback);
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

it('starts Google sign-in with a same-origin browser GET, not an API request from JavaScript', () => {
  const fetch = mockApi();
  const xhr = vi.spyOn(XMLHttpRequest.prototype, 'open');
  openApp('/login');

  const link = screen.getByRole<HTMLAnchorElement>('link', { name: /google/i });
  expect(link.tagName).toBe('A');
  expect(link.href).toBe(new URL(startPath, window.location.origin).href);
  expect(['', '_self']).toContain(link.target);
  expect(link.hasAttribute('download')).toBe(false);

  // Observe whether React intercepted the click, then stop jsdom from trying to navigate.
  const observeClick = vi.fn();
  function stopNavigation(event: MouseEvent) {
    observeClick(event.defaultPrevented);
    event.preventDefault();
  }
  document.addEventListener('click', stopNavigation);
  try {
    fireEvent.click(link);
    expect(observeClick).toHaveBeenCalledExactlyOnceWith(false);
  } finally {
    document.removeEventListener('click', stopNavigation);
  }
  expect(fetch).not.toHaveBeenCalled();
  expect(xhr).not.toHaveBeenCalled();
  expectSignedOut();
});

it.each([
  ['missing code', `${callbackPagePath}?state=${callback.state}`],
  ['missing state', `${callbackPagePath}?code=${encodeURIComponent(callback.code)}`],
  ['provider denial', `${callbackEntry}&error=access_denied`],
])('rejects a callback with %s without exchanging a code', async (_scenario, entry) => {
  const fetch = mockApi();
  openApp(entry);

  await screen.findByRole('alert');
  await expectProtectedRouteBlocked('/login');
  expect(fetch).not.toHaveBeenCalled();
});

it('stays signed out when the server rejects the browser-bound attempt', async () => {
  const problem: components['schemas']['ProblemDetail'] = {
    type: 'about:blank', title: 'Bad Request', status: 400,
    detail: 'No matching Google sign-in attempt for this browser.',
    instance: callbackApiPath, correlationId: 'test-google-callback-rejection',
  };
  const fetch = mockApi({
    [callbackApiPath]: Response.json(problem, { status: 400, headers: { 'Content-Type': 'application/problem+json' } }),
  });
  openApp(callbackEntry);

  await screen.findByRole('alert');
  await expectProtectedRouteBlocked('/login');
  expect(fetch).toHaveBeenCalledOnce();
  await expectCallbackPost(fetch.mock.calls[0][0]);
});

it('posts code and state through the shared API and signs in only after 200 AUTHENTICATED', async () => {
  const exchange = deferResponse();
  const post = vi.spyOn(apiClient, 'POST');
  const fetch = mockApi({
    [callbackApiPath]: exchange.response,
    '/api/v1/rbac/me/access': Response.json({ privileges: [] }),
  });
  openApp(callbackEntry);

  await waitFor(() => expect(fetch).toHaveBeenCalledOnce());
  expect(post).toHaveBeenCalledWith(callbackApiPath, expect.objectContaining({ body: callback }));
  await expectCallbackPost(fetch.mock.calls[0][0]);
  expectSignedOut();

  await act(async () => { exchange.resolve(Response.json(authenticated, { status: 200 })); });
  await screen.findByRole('heading', overview);
  expect(screen.getByLabelText('Current path').textContent).toBe('/');
  expect(fetch).toHaveBeenCalledTimes(2);
  expect(new URL(fetch.mock.calls[1][0].url).pathname).toBe('/api/v1/rbac/me/access');
});

it('shows the approval hold on 201 PENDING_APPROVAL without unlocking the overview', async () => {
  const fetch = mockApi({ [callbackApiPath]: Response.json(pending, { status: 201 }) });
  openApp(callbackEntry);

  await screen.findByText(/(?:awaiting|pending|requires) (?:administrator |administrative )?(?:approval|review)/i);
  await expectProtectedRouteBlocked('/login');
  expect(fetch).toHaveBeenCalledOnce();
  await expectCallbackPost(fetch.mock.calls[0][0]);
});

it('reuses /mfa on 200 MFA_REQUIRED and establishes a session only after verification', async () => {
  const verification = deferResponse();
  const fetch = mockApi({
    [callbackApiPath]: Response.json(challenge, { status: 200 }),
    [verifyPath]: verification.response,
  });
  openApp(callbackEntry);

  await screen.findByRole('heading', { name: 'Verify your identity' });
  expect(screen.getByLabelText('Current path').textContent).toBe('/mfa');
  await expectProtectedRouteBlocked('/mfa');
  expect(fetch).toHaveBeenCalledOnce();
  await expectCallbackPost(fetch.mock.calls[0][0]);

  fireEvent.change(screen.getByLabelText(/authenticator code/i), { target: { value: '012345' } });
  fireEvent.click(screen.getByRole('button', { name: /verify and continue/i }));
  await waitFor(() => expect(fetch).toHaveBeenCalledTimes(2));
  const [request] = fetch.mock.calls[1];
  expect(request.url).toBe(new URL(verifyPath, window.location.origin).href);
  expect(request.method).toBe('POST');
  expect(request.headers.has('Authorization')).toBe(false);
  expect(await request.json()).toEqual({ mfaToken: challenge.mfaToken, code: '012345' });
  expect(screen.getByLabelText('Current path').textContent).toBe('/mfa');
  expectSignedOut();

  await act(async () => { verification.resolve(Response.json(authenticated, { status: 200 })); });
  await screen.findByRole('heading', overview);
  expect(screen.getByLabelText('Current path').textContent).toBe('/');
});
