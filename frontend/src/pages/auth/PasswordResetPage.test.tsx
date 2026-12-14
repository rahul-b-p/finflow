import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter, useLocation } from 'react-router-dom';
import { afterEach, expect, it, vi } from 'vitest';
import { App } from '../../App';

const requestPath = '/api/v1/auth/password-reset/request';
const confirmPath = '/api/v1/auth/password-reset/confirm';

function CurrentPath() {
  return <output aria-label="Current path">{useLocation().pathname}</output>;
}

function openApp(entry = '/password-reset') {
  render(<MemoryRouter initialEntries={[entry]}><App /><CurrentPath /></MemoryRouter>);
}

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

it('shows the same generic acknowledgment for any email and completes recovery with a valid code', async () => {
  const fetch = vi.fn(async (request: Request) => {
    const path = new URL(request.url).pathname;
    if (path === requestPath) {
      expect(await request.json()).toEqual({ email: 'member@example.test' });
      return Response.json(
        { message: 'If your email is registered, a password reset code has been sent.' },
        { status: 200 },
      );
    }
    if (path === confirmPath) {
      expect(await request.json()).toEqual({
        email: 'member@example.test',
        otp: '492019',
        newPassword: 'BrandNewP@ss2026!',
      });
      return Response.json(
        { message: 'Password reset successful. All active sessions have been terminated.' },
        { status: 200 },
      );
    }
    throw new Error(`Unexpected request: ${request.method} ${path}`);
  });
  vi.stubGlobal('fetch', fetch);

  openApp('/login');
  fireEvent.click(screen.getByRole('link', { name: /forgot password/i }));
  expect(screen.getByLabelText('Current path').textContent).toBe('/password-reset');

  fireEvent.change(screen.getByLabelText('Email'), { target: { value: 'member@example.test' } });
  fireEvent.click(screen.getByRole('button', { name: 'Send reset code' }));

  const notice = await screen.findByText(/if your email is registered/i);
  expect(notice.getAttribute('role')).toBe('status');
  expect(fetch).toHaveBeenCalledTimes(1);

  fireEvent.change(screen.getByLabelText('Verification code'), { target: { value: '492019' } });
  fireEvent.change(screen.getByLabelText('New password'), { target: { value: 'BrandNewP@ss2026!' } });
  fireEvent.click(screen.getByRole('button', { name: 'Reset password' }));

  expect(await screen.findByRole('heading', { name: 'Password updated' })).toBeTruthy();
  expect(screen.getByRole('link', { name: /sign in/i }).getAttribute('href')).toBe('/login');
  expect(fetch).toHaveBeenCalledTimes(2);
});

it('shows invalid or expired code feedback on 400 and preserves the form for retry', async () => {
  const fetch = vi.fn(async () => Response.json(
    { title: 'Bad Request', status: 400, detail: 'Invalid or expired password reset code' },
    { status: 400, headers: { 'Content-Type': 'application/problem+json' } },
  ));
  vi.stubGlobal('fetch', fetch);

  openApp('/password-reset');
  fireEvent.click(screen.getByRole('button', { name: /already have a code/i }));
  fireEvent.change(screen.getByLabelText('Email'), { target: { value: 'member@example.test' } });
  fireEvent.change(screen.getByLabelText('Verification code'), { target: { value: '000000' } });
  fireEvent.change(screen.getByLabelText('New password'), { target: { value: 'BrandNewP@ss2026!' } });
  fireEvent.click(screen.getByRole('button', { name: 'Reset password' }));

  const alert = await screen.findByRole('alert');
  expect(alert.textContent).toMatch(/invalid or expired/i);
  expect(screen.queryByRole('heading', { name: 'Password updated' })).toBeNull();
  expect((screen.getByRole('button', { name: 'Reset password' }) as HTMLButtonElement).disabled).toBe(false);
});

it('shows cooldown feedback with countdown on 429 and blocks confirmation until cooldown ends', async () => {
  vi.useFakeTimers();
  const fetch = vi.fn(async () => Response.json(
    { title: 'Too Many Requests', status: 429, detail: 'Too many incorrect password reset codes.' },
    { status: 429, headers: { 'Content-Type': 'application/problem+json', 'Retry-After': '12' } },
  ));
  vi.stubGlobal('fetch', fetch);

  openApp('/password-reset');
  fireEvent.click(screen.getByRole('button', { name: /already have a code/i }));
  fireEvent.change(screen.getByLabelText('Email'), { target: { value: 'member@example.test' } });
  fireEvent.change(screen.getByLabelText('Verification code'), { target: { value: '000000' } });
  fireEvent.change(screen.getByLabelText('New password'), { target: { value: 'BrandNewP@ss2026!' } });
  await act(async () => {
    fireEvent.click(screen.getByRole('button', { name: 'Reset password' }));
  });

  expect(screen.getByRole('alert').textContent).toMatch(/wait 12 seconds/i);
  expect(screen.getByRole('timer').textContent).toMatch(/12 seconds/);
  expect(screen.queryByRole('button', { name: 'Reset password' })).toBeNull();

  await act(async () => {
    await vi.advanceTimersByTimeAsync(12_000);
  });

  expect(screen.getByRole('button', { name: 'Reset password' })).toBeTruthy();
  expect(fetch).toHaveBeenCalledOnce();
});

it('does not submit a new password that fails complexity rules', () => {
  const fetch = vi.fn();
  vi.stubGlobal('fetch', fetch);

  openApp('/password-reset');
  fireEvent.click(screen.getByRole('button', { name: /already have a code/i }));
  fireEvent.change(screen.getByLabelText('Email'), { target: { value: 'member@example.test' } });
  fireEvent.change(screen.getByLabelText('Verification code'), { target: { value: '492019' } });
  fireEvent.change(screen.getByLabelText('New password'), { target: { value: 'weak' } });
  fireEvent.click(screen.getByRole('button', { name: 'Reset password' }));

  expect((screen.getByLabelText('New password') as HTMLInputElement).validity.patternMismatch).toBe(true);
  expect(fetch).not.toHaveBeenCalled();
});
