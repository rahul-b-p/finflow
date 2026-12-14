import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter, useNavigate } from 'react-router-dom';
import { afterEach, expect, it, vi } from 'vitest';
import { App } from '../../App';

const registration = {
  firstName: 'Test',
  lastName: 'Member',
  email: 'member@example.test',
  phone: '+15551234567',
  password: 'Example1!',
};

function ProtectedRouteAttempt() {
  const navigate = useNavigate();
  return <button onClick={() => navigate('/')}>Open protected overview</button>;
}

function openApp(path: string) {
  render(
    <MemoryRouter initialEntries={[path]}>
      <App />
      <ProtectedRouteAttempt />
    </MemoryRouter>,
  );
}

function mockAuthResponse(status: number, body: object) {
  const fetch = vi.fn(async (_request: Request) => new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': status === 201 ? 'application/json' : 'application/problem+json' },
  }));
  vi.stubGlobal('fetch', fetch);
  return fetch;
}

function submitRegistration(phone = registration.phone, password = registration.password) {
  for (const [label, value] of [
    ['First name', registration.firstName], ['Last name', registration.lastName],
    ['Email', registration.email], ['Phone (optional)', phone], ['Password', password],
  ]) {
    fireEvent.change(screen.getByLabelText(label), { target: { value } });
  }
  fireEvent.click(screen.getByRole('button', { name: 'Submit registration' }));
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it('shows pending approval after registration and still denies access to the protected overview', async () => {
  const fetch = mockAuthResponse(201, { status: 'PENDING_APPROVAL', message: 'Registration submitted.' });
  openApp('/login');
  fireEvent.click(screen.getByRole('link', { name: 'Create account' }));
  expect(screen.getByRole('heading', { name: 'Create your account' })).toBeTruthy();
  submitRegistration();

  const heading = await screen.findByRole('heading', { name: 'Awaiting approval' });
  expect(document.activeElement).toBe(heading);
  expect(screen.getByText(/sign in once an administrator approves your account/i)).toBeTruthy();
  expect(screen.getByRole('link', { name: 'Return to sign in' }).getAttribute('href')).toBe('/login');
  expect(fetch).toHaveBeenCalledOnce();
  const [request] = fetch.mock.calls[0];
  expect(request.method).toBe('POST');
  expect(new URL(request.url).pathname).toBe('/api/v1/auth/register');
  expect(request.headers.has('Authorization')).toBe(false);
  expect(await request.json()).toEqual(registration);

  fireEvent.click(screen.getByRole('button', { name: 'Open protected overview' }));
  expect(await screen.findByRole('heading', { name: 'Welcome back' })).toBeTruthy();
  expect(screen.queryByRole('heading', { name: 'Financial overview' })).toBeNull();
  expect(fetch).toHaveBeenCalledOnce();
});

it('shows duplicate-email feedback and leaves the registration form available', async () => {
  const fetch = mockAuthResponse(409, { title: 'Conflict', status: 409, detail: 'Duplicate email' });
  openApp('/register');
  submitRegistration('');

  expect((await screen.findByRole('alert')).textContent).toMatch(/account with this email address already exists/i);
  expect(screen.queryByRole('heading', { name: 'Awaiting approval' })).toBeNull();
  expect((screen.getByLabelText('Email') as HTMLInputElement).value).toBe(registration.email);
  expect((screen.getByRole('button', { name: 'Submit registration' }) as HTMLButtonElement).disabled).toBe(false);
  expect(fetch).toHaveBeenCalledOnce();
  expect(await fetch.mock.calls[0][0].json()).not.toHaveProperty('phone');
});

it('explains the approval hold when a pending account tries to sign in', async () => {
  const fetch = mockAuthResponse(403, {
    type: 'https://finflow.internal/errors/account-pending-approval',
    title: 'Forbidden',
    status: 403,
  });
  openApp('/login');
  fireEvent.change(screen.getByLabelText('Email'), { target: { value: registration.email } });
  fireEvent.change(screen.getByLabelText('Password'), { target: { value: registration.password } });
  fireEvent.click(screen.getByRole('button', { name: 'Continue' }));

  expect((await screen.findByRole('alert')).textContent).toMatch(/awaiting administrator approval/i);
  expect(screen.queryByRole('heading', { name: 'Financial overview' })).toBeNull();
  expect(new URL(fetch.mock.calls[0][0].url).pathname).toBe('/api/v1/auth/login');
});

it('does not submit a password that fails the contract complexity rules', () => {
  const fetch = mockAuthResponse(201, { status: 'PENDING_APPROVAL', message: 'Registration submitted.' });
  openApp('/register');
  submitRegistration('', 'lowercase');

  expect((screen.getByLabelText('Password') as HTMLInputElement).validity.patternMismatch).toBe(true);
  expect(fetch).not.toHaveBeenCalled();
});
