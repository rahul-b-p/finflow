import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, useLocation } from 'react-router-dom';
import { afterEach, expect, it, vi } from 'vitest';
import { App } from '../../App';
import type { components } from '../../api/generated/auth';
import type { components as Rbac } from '../../api/generated/rbac';

const credentials = { email: 'enroll@example.test', password: 'test-only' } satisfies components['schemas']['LoginRequest'];
const enrollPrompt: components['schemas']['RequiredEnrollmentResponse'] = {
  status: 'MFA_ENROLLMENT_REQUIRED',
  enrollmentToken: 'enroll-continuation-token',
  expiresIn: 300,
};
const details: components['schemas']['RequiredEnrollmentDetails'] = {
  otpauthUri: 'otpauth://totp/FinFlow:enroll@example.test?secret=JBSWY3DPEHPK3PXP&issuer=FinFlow',
};
const session: components['schemas']['AuthSuccessResponse'] = {
  status: 'AUTHENTICATED',
  accessToken: 'enrolled-access',
  refreshToken: 'enrolled-refresh',
  tokenType: 'Bearer',
  expiresIn: 600,
  user: { id: 'id_enrolled_member', email: credentials.email, firstName: 'Enroll', lastName: 'User', roles: ['END_USER'] },
};

function LocationDisplay() {
  const { pathname } = useLocation();
  return <output aria-label="Current route">{pathname}</output>;
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  sessionStorage.clear();
  localStorage.clear();
});

it('completes password required enrollment in memory only, denies access before confirmation, and signs in once verified', async () => {
  const setupRequests: components['schemas']['RequiredEnrollmentSetup'][] = [];
  const confirmRequests: components['schemas']['RequiredEnrollmentConfirmation'][] = [];

  vi.stubGlobal('fetch', vi.fn(async (request: Request) => {
    const url = new URL(request.url);
    const key = `${request.method} ${url.pathname}`;
    if (key === 'POST /api/v1/auth/login') return Response.json(enrollPrompt);
    if (key === 'POST /api/v1/auth/mfa/enrollment/setup') {
      setupRequests.push(await request.json() as components['schemas']['RequiredEnrollmentSetup']);
      return Response.json(details);
    }
    if (key === 'POST /api/v1/auth/mfa/enrollment/confirm') {
      const body = await request.json() as components['schemas']['RequiredEnrollmentConfirmation'];
      confirmRequests.push(body);
      if (body.code === '000000') {
        return Response.json({ errorCode: 'INVALID_OTP', detail: 'Invalid authenticator code.' }, { status: 400 });
      }
      return Response.json(session);
    }
    if (key === 'GET /api/v1/rbac/me/access') {
      return Response.json({ privileges: ['RBAC:FEATURE_READ'] } satisfies Rbac['schemas']['EffectiveAccess']);
    }
    throw new Error(`Unexpected request: ${key}`);
  }));

  render(<MemoryRouter initialEntries={['/login']}><App /><LocationDisplay /></MemoryRouter>);
  fireEvent.change(screen.getByLabelText('Email'), { target: { value: credentials.email } });
  fireEvent.change(screen.getByLabelText('Password'), { target: { value: credentials.password } });
  fireEvent.click(screen.getByRole('button', { name: 'Continue' }));

  expect(await screen.findByRole('heading', { name: 'Set up authenticator' })).toBeTruthy();
  expect(screen.getByLabelText('Current route').textContent).toBe('/mfa/enroll');
  await waitFor(() => expect(setupRequests).toEqual([{ enrollmentToken: enrollPrompt.enrollmentToken }]));
  expect(screen.getByText(/JBSWY3DPEHPK3PXP/)).toBeTruthy();

  // Continuation token stays in memory only — never written to browser storage
  expect(JSON.stringify(sessionStorage)).not.toContain(enrollPrompt.enrollmentToken);
  expect(JSON.stringify(localStorage)).not.toContain(enrollPrompt.enrollmentToken);
  expect(JSON.stringify(sessionStorage)).not.toContain('JBSWY3DPEHPK3PXP');

  // Invalid code stays on enrollment page with alert
  fireEvent.change(screen.getByLabelText('Authenticator code'), { target: { value: '000000' } });
  fireEvent.click(screen.getByRole('button', { name: 'Confirm setup' }));
  expect((await screen.findByRole('alert')).textContent).toMatch(/invalid|expired/i);

  // Valid code completes enrollment and establishes authenticated overview
  fireEvent.change(screen.getByLabelText('Authenticator code'), { target: { value: '123456' } });
  fireEvent.click(screen.getByRole('button', { name: 'Confirm setup' }));
  expect(await screen.findByRole('heading', { name: 'Financial overview' })).toBeTruthy();
  expect(confirmRequests).toHaveLength(2);
  expect(confirmRequests[1]).toEqual({ enrollmentToken: enrollPrompt.enrollmentToken, code: '123456' });
});

it('routes Google callback MFA_ENROLLMENT_REQUIRED to required enrollment and handles cooldown/expiry', async () => {
  vi.stubGlobal('fetch', vi.fn(async (request: Request) => {
    const url = new URL(request.url);
    const key = `${request.method} ${url.pathname}`;
    if (key === 'POST /api/v1/auth/oauth2/google/callback') return Response.json(enrollPrompt);
    if (key === 'POST /api/v1/auth/mfa/enrollment/setup') return Response.json(details);
    if (key === 'POST /api/v1/auth/mfa/enrollment/confirm') {
      return Response.json({ errorCode: 'MFA_COOLDOWN' }, { status: 429, headers: { 'Retry-After': '120' } });
    }
    throw new Error(`Unexpected request: ${key}`);
  }));

  render(
    <MemoryRouter initialEntries={['/oauth2/google/callback?code=g-code&state=g-state']}>
      <App />
      <LocationDisplay />
    </MemoryRouter>,
  );

  expect(await screen.findByRole('heading', { name: 'Set up authenticator' })).toBeTruthy();
  await screen.findByText(/JBSWY3DPEHPK3PXP/);

  fireEvent.change(screen.getByLabelText('Authenticator code'), { target: { value: '654321' } });
  fireEvent.click(screen.getByRole('button', { name: 'Confirm setup' }));
  expect((await screen.findByRole('alert')).textContent).toMatch(/120 seconds|too many/i);
  expect(screen.getByRole('link', { name: 'Back to sign in' })).toBeTruthy();
});
