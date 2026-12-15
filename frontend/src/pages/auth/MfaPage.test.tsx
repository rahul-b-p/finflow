import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, useLocation, useNavigate } from 'react-router-dom';
import { afterEach, expect, it, vi } from 'vitest';
import { App } from '../../App';
import type { components } from '../../api/generated/auth';

const loginPath = '/api/v1/auth/login';
const setupPath = '/api/v1/auth/mfa/setup';
const confirmPath = '/api/v1/auth/mfa/confirm';
const verifyPath = '/api/v1/auth/mfa/verify';
const accessPath = '/api/v1/rbac/me/access';
const credentials = { email: 'member@example.test', password: 'test-only' };
const session: components['schemas']['AuthSuccessResponse'] = {
  status: 'AUTHENTICATED',
  accessToken: 'test-access',
  refreshToken: 'test-refresh',
  tokenType: 'Bearer',
  expiresIn: 900,
  user: { id: 'id_test-only', email: credentials.email, firstName: 'Test', lastName: 'Member', roles: [] },
};
const challenge: components['schemas']['MfaChallengeResponse'] = {
  status: 'MFA_REQUIRED', mfaToken: 'test-challenge', expiresIn: 300,
};
const setup: components['schemas']['MfaSetupResponse'] = {
  secret: 'JBSWY3DPEHPK3PXP',
  qrCodeUri: 'otpauth://totp/FinFlow:member@example.test?secret=JBSWY3DPEHPK3PXP&issuer=FinFlow',
};
const overview = { name: 'Financial overview' };

function RouterControls() {
  const { pathname } = useLocation();
  const navigate = useNavigate();
  return (
    <>
      <output data-testid="pathname">{pathname}</output>
      <button onClick={() => navigate('/')}>Visit overview route</button>
      <button onClick={() => navigate('/account/mfa')}>Visit MFA enrollment route</button>
    </>
  );
}

function openApp() {
  render(<MemoryRouter initialEntries={['/login']}><RouterControls /><App /></MemoryRouter>);
}

function json(body: object, init?: ResponseInit) {
  return Response.json(body, init);
}

function mockApi(responses: Record<string, Response[]>) {
  const fetch = vi.fn(async (request: Request) => {
    const path = new URL(request.url).pathname;
    const response = responses[path]?.shift();
    if (!response) throw new Error(`Unexpected request: ${request.method} ${path}`);
    return response;
  });
  vi.stubGlobal('fetch', fetch);
  return fetch;
}

function submitLogin() {
  fireEvent.change(screen.getByLabelText('Email'), { target: { value: credentials.email } });
  fireEvent.change(screen.getByLabelText('Password'), { target: { value: credentials.password } });
  fireEvent.click(screen.getByRole('button', { name: 'Continue' }));
}

async function startChallenge() {
  openApp();
  submitLogin();
  await waitFor(() => expect(screen.getByTestId('pathname').textContent).toBe('/mfa'));
  await screen.findByLabelText(/authenticator code/i);
  expect(screen.queryByRole('heading', overview)).toBeNull();
}

function submitCode(code: string, button: RegExp) {
  fireEvent.change(screen.getByLabelText(/authenticator code/i), { target: { value: code } });
  fireEvent.click(screen.getByRole('button', { name: button }));
}

function expectPost(request: Request, path: string, authorization: string | null = null) {
  expect(new URL(request.url).pathname).toBe(path);
  expect(request.method).toBe('POST');
  expect(request.headers.get('Authorization')).toBe(authorization);
}

function verificationProblem(status: 400 | 429, detail: string, retryAfter?: number) {
  const headers = new Headers({ 'Content-Type': status === 429 ? 'application/problem+json' : 'application/json' });
  if (retryAfter !== undefined) headers.set('Retry-After', String(retryAfter));
  return json({ type: 'about:blank', title: status === 429 ? 'Too Many Requests' : 'Bad Request', status, detail, instance: verifyPath }, { status, headers });
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it('sets up and confirms MFA from the signed-in enrollment route', async () => {
  const fetch = mockApi({
    [loginPath]: [json(session)],
    [accessPath]: [json({ privileges: [] })],
    [setupPath]: [json(setup)],
    [confirmPath]: [json({ message: 'MFA enabled' })],
  });
  openApp();
  submitLogin();
  await screen.findByRole('heading', overview);
  fireEvent.click(screen.getByRole('button', { name: 'Visit MFA enrollment route' }));
  expect(screen.getByTestId('pathname').textContent).toBe('/account/mfa');

  const enabled = /(?:MFA|multi-factor authentication|two-factor authentication).*(?:enabled|activated)/i;
  const setupButton = await screen.findByRole('button', { name: /(?:set up|start).*(?:MFA|authentication)/i });
  await waitFor(() => expect(fetch).toHaveBeenCalledTimes(2));
  fireEvent.click(setupButton);
  expect(await screen.findByText(setup.secret)).toBeTruthy();
  expect(screen.queryByText(enabled)).toBeNull();
  expect(fetch).toHaveBeenCalledTimes(3);

  submitCode('012345', /confirm/i);
  expect(await screen.findByText(enabled)).toBeTruthy();
  expect(fetch).toHaveBeenCalledTimes(4);
  const [, , [setupRequest], [confirmRequest]] = fetch.mock.calls;
  expectPost(setupRequest, setupPath, `Bearer ${session.accessToken}`);
  expectPost(confirmRequest, confirmPath, `Bearer ${session.accessToken}`);
  expect(await confirmRequest.json()).toEqual({ code: '012345' });
});

it.each([
  ['/', 'Visit overview route'],
  ['/account/mfa', 'Visit MFA enrollment route'],
])('does not unlock %s with a pending sign-in challenge', async (path, button) => {
  const fetch = mockApi({ [loginPath]: [json(challenge)] });
  await startChallenge();
  fireEvent.click(screen.getByRole('button', { name: button }));

  await waitFor(() => expect(screen.getByTestId('pathname').textContent).toMatch(/^\/(?:login|mfa)$/));
  expect(screen.getByTestId('pathname').textContent).not.toBe(path);
  expect(screen.queryByRole('heading', overview)).toBeNull();
  expect(fetch).toHaveBeenCalledOnce();
});

it('shows invalid or expired code feedback on 400 and unlocks the overview only after a valid retry', async () => {
  const fetch = mockApi({
    [loginPath]: [json(challenge)],
    [verifyPath]: [verificationProblem(400, 'The authenticator code is invalid or expired.'), json(session)],
    [accessPath]: [json({ privileges: [] })],
  });
  await startChallenge();
  submitCode('111111', /verify/i);

  expect((await screen.findByRole('alert')).textContent).toMatch(/invalid|expired/i);
  expect(screen.getByTestId('pathname').textContent).toBe('/mfa');
  expect(screen.queryByRole('heading', overview)).toBeNull();

  submitCode('012345', /verify/i);
  expect(await screen.findByRole('heading', overview)).toBeTruthy();
  expect(screen.getByTestId('pathname').textContent).toBe('/');
  await waitFor(() => expect(fetch).toHaveBeenCalledTimes(4));
  const [, [rejectedRequest], [acceptedRequest]] = fetch.mock.calls;
  expectPost(rejectedRequest, verifyPath);
  expectPost(acceptedRequest, verifyPath);
  expect(await rejectedRequest.json()).toEqual({ mfaToken: challenge.mfaToken, code: '111111' });
  expect(await acceptedRequest.json()).toEqual({ mfaToken: challenge.mfaToken, code: '012345' });
});

it('shows the server-provided cooldown on 429 without starting a session', async () => {
  const fetch = mockApi({
    [loginPath]: [json(challenge)],
    [verifyPath]: [verificationProblem(429, 'Too many incorrect authenticator codes.', 47)],
  });
  await startChallenge();
  submitCode('111111', /verify/i);

  const alert = await screen.findByRole('alert');
  expect(alert.textContent).toMatch(/wait|cooldown|try again/i);
  expect(alert.textContent).toMatch(/\b4[67]\s*(?:seconds?\b|s\b)|\b0:4[67]\b/i);
  expect(screen.queryByRole('heading', overview)).toBeNull();
  expect(fetch).toHaveBeenCalledTimes(2);
  const [, [request]] = fetch.mock.calls;
  expectPost(request, verifyPath);
  expect(await request.json()).toEqual({ mfaToken: challenge.mfaToken, code: '111111' });
  expect(screen.queryByRole('button', { name: /verify/i })).toBeNull();
});

it('discards a successful verification response if the user cancelled while waiting', async () => {
  let finishVerification!: (response: Response) => void;
  const verification = new Promise<Response>((resolve) => { finishVerification = resolve; });
  const fetch = vi.fn((request: Request) => new URL(request.url).pathname === loginPath ? json(challenge) : verification);
  vi.stubGlobal('fetch', fetch);
  await startChallenge();
  submitCode('012345', /verify/i);
  expect(fetch).toHaveBeenCalledTimes(2);

  fireEvent.click(screen.getByRole('link', { name: 'Back to sign in' }));
  await screen.findByRole('heading', { name: 'Welcome back' });
  await act(async () => { finishVerification(json(session)); });
  expect(screen.getByTestId('pathname').textContent).toBe('/login');
  expect(screen.queryByRole('heading', overview)).toBeNull();
});
