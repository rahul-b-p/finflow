import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, expect, it, vi } from 'vitest';
import { App } from '../../App';
import type { components } from '../../api/generated/rbac';

type Feature = components['schemas']['MemberFeature'];
const rejected: Feature = { privilege: 'PAYMENT:EXPORT', label: 'Export payment statements', accessStatus: 'REJECTED', canRequest: true };
const granted: Feature = { privilege: 'PAYMENT:READ', label: 'View payments', accessStatus: 'GRANTED', canRequest: false };
type RequestSummary = components['schemas']['RequestSummary'];
const previous: RequestSummary = { requestRef: 'id_previous', feature: { privilege: rejected.privilege, label: rejected.label }, status: 'REJECTED', submittedAt: '2026-12-01T10:00:00Z', decidedAt: '2026-12-02T10:00:00Z' };
const pending: RequestSummary = { requestRef: 'id_pending', feature: previous.feature, status: 'REQUESTED', submittedAt: '2026-12-03T10:00:00Z' };

function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

function setup(options: { submitStatus?: number; readStatus?: number; historyStatus?: number; canCreate?: boolean; features?: Feature[] } = {}) {
  let features = options.features ?? [granted, rejected];
  let history = [previous];
  const writes: unknown[] = [];
  vi.stubGlobal('fetch', vi.fn(async (request: Request) => {
    const { pathname } = new URL(request.url);
    if (pathname === '/api/v1/auth/login') {
      return json({ status: 'AUTHENTICATED', accessToken: 'member-token', refreshToken: 'member-refresh', expiresIn: 900,
        user: { id: 'id_member', email: 'member@example.test', firstName: 'Test', lastName: 'Member', roles: ['SUPER_ADMIN'] } });
    }
    expect(request.headers.get('Authorization')).toBe('Bearer member-token');
    if (pathname.endsWith('/me/access')) {
      return json({ privileges: ['RBAC:FEATURE_READ', ...(options.canCreate === false ? [] : ['RBAC:REQUEST_CREATE'])] });
    }
    if (pathname.endsWith('/me/features')) {
      return options.readStatus ? json({}, options.readStatus) : json(features);
    }
    if (pathname.endsWith('/me/requests') && request.method === 'GET') {
      return options.historyStatus ? json({}, options.historyStatus) : json({ items: history, page: 0, hasMore: false });
    }
    if (pathname.endsWith('/me/requests') && request.method === 'POST') {
      writes.push(await request.json());
      const status = options.submitStatus ?? 201;
      if (status === 409 || status === 201) {
        features = [granted, { ...rejected, accessStatus: 'REQUESTED', canRequest: false }];
        history = [pending, previous];
      }
      return status === 201 ? json(pending, 201) : json({ detail: 'Do not show raw errors' }, status);
    }
    throw new Error(`Unexpected request: ${pathname}`);
  }));
  render(<MemoryRouter initialEntries={['/login']}><App /></MemoryRouter>);
  fireEvent.change(screen.getByLabelText('Email'), { target: { value: 'member@example.test' } });
  fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'test-only' } });
  fireEvent.click(screen.getByRole('button', { name: 'Continue' }));
  return writes;
}

async function openAccess() {
  const nav = within(await screen.findByRole('navigation', { name: 'Member navigation' }));
  fireEvent.click(await nav.findByRole('link', { name: 'Feature access' }));
}

async function openForm() {
  await openAccess();
  fireEvent.click(await screen.findByRole('link', { name: /Request access/ }));
  return screen.findByRole('textbox', { name: 'Business reason' });
}

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

it('shows current grants and personal rejection history, then records a retry as requested, not granted', async () => {
  const writes = setup();
  const reason = await openForm();
  expect(screen.getByText(/previous request was rejected/i)).toBeTruthy();
  fireEvent.change(reason, { target: { value: '  For monthly reconciliation  ' } });
  fireEvent.click(screen.getByRole('button', { name: 'Send request' }));
  expect(await screen.findByText(/request submitted/i)).toBeTruthy();
  const features = within(await screen.findByRole('region', { name: 'Available features' }));
  expect(await features.findByText('Requested')).toBeTruthy();
  expect(features.getAllByText('Granted')).toHaveLength(1);
  expect(features.queryByRole('link', { name: /Request access/ })).toBeNull();
  const history = within(await screen.findByRole('region', { name: 'Request history' }));
  expect(await history.findByText('Rejected')).toBeTruthy();
  expect(history.getByText('Requested')).toBeTruthy();
  expect(writes).toEqual([{ privilege: 'PAYMENT:EXPORT', reason: 'For monthly reconciliation' }]);
});

it('focuses the labeled reason on invalid input, without making a request', async () => {
  const writes = setup();
  const reason = await openForm();
  for (const [value, message] of [['   ', /enter a business reason/i], ['a'.repeat(1001), /1000 characters/i]] as const) {
    fireEvent.change(reason, { target: { value } });
    fireEvent.click(screen.getByRole('button', { name: 'Send request' }));
    expect((await screen.findByRole('alert')).textContent).toMatch(message);
    expect(reason.getAttribute('aria-invalid')).toBe('true');
    expect(document.activeElement).toBe(reason);
  }
  expect(writes).toEqual([]);
});

it('reconciles a duplicate against current feature state without announcing success', async () => {
  const writes = setup({ submitStatus: 409 });
  const reason = await openForm();
  fireEvent.change(reason, { target: { value: 'For reconciliation' } });
  fireEvent.click(screen.getByRole('button', { name: 'Send request' }));
  expect(await screen.findByText('Requested')).toBeTruthy();
  expect(screen.queryByRole('button', { name: 'Send request' })).toBeNull();
  expect(screen.queryByText(/request submitted/i)).toBeNull();
  expect(writes).toHaveLength(1);
});

it.each([403, 503])('distinguishes a failed submission (%s) from success', async (submitStatus) => {
  const writes = setup({ submitStatus });
  const reason = await openForm();
  fireEvent.change(reason, { target: { value: 'For reconciliation' } });
  fireEvent.click(screen.getByRole('button', { name: 'Send request' }));
  expect((await screen.findByRole('alert')).textContent).toMatch(submitStatus === 403 ? /not allowed/i : /could not confirm/i);
  expect(screen.queryByText(/request submitted|Do not show raw errors/i)).toBeNull();
  expect(writes).toHaveLength(1);
});

it.each([403, 503])('does not treat a failed feature read (%s) as an empty list', async (readStatus) => {
  setup({ readStatus });
  await openAccess();
  expect((await screen.findByRole('alert')).textContent).toMatch(readStatus === 403 ? /denied/i : /unavailable/i);
  expect(screen.queryByText(/no features/i)).toBeNull();
});

it('keeps granted feature data visible when history is unavailable and hides request controls without the grant', async () => {
  setup({ canCreate: false, historyStatus: 503, features: [granted, rejected] });
  await openAccess();
  expect(await screen.findByText('Granted')).toBeTruthy();
  expect((await screen.findByRole('alert')).textContent).toMatch(/request history is unavailable/i);
  expect(screen.queryByRole('link', { name: /Request access/ })).toBeNull();
});

it('exposes the same member navigation through a keyboard-operable mobile disclosure', async () => {
  setup();
  const toggle = await screen.findByRole('button', { name: 'Menu' });
  const menu = document.getElementById(toggle.getAttribute('aria-controls')!)!;
  expect(menu.hidden).toBe(true);
  toggle.focus();
  fireEvent.click(toggle); // Native button activation is shared by click, Enter and Space.
  expect(toggle.getAttribute('aria-expanded')).toBe('true');
  const mobile = within(menu);
  const accessLink = await mobile.findByRole('link', { name: 'Feature access' });
  expect(document.activeElement).toBe(mobile.getByRole('link', { name: 'Overview' }));
  expect(mobile.queryByRole('link', { name: 'Access control' })).toBeNull();
  accessLink.focus();
  fireEvent.keyDown(accessLink, { key: 'Escape' });
  expect(menu.hidden).toBe(true);
  expect(document.activeElement).toBe(toggle);
  fireEvent.click(toggle);
  fireEvent.click(mobile.getByRole('link', { name: 'Feature access' }));
  expect(await screen.findByRole('heading', { name: 'Feature access', level: 1 })).toBeTruthy();
});
