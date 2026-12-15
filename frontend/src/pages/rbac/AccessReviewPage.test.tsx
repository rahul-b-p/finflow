import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter, useLocation } from 'react-router-dom';
import { afterEach, expect, it, vi } from 'vitest';
import { App } from '../../App';
import type { components } from '../../api/generated/rbac';

type ReviewDetail = components['schemas']['ReviewDetail'];
const reason = '<img src=x onerror="alert(1)"> Monthly reconciliation';
const request: ReviewDetail = {
  requestRef: 'id_old', requesterLabel: 'Member ••42', feature: { privilege: 'PAYMENT:EXPORT', label: 'Payment statement export' },
  status: 'REQUESTED', submittedAt: '2026-12-03T10:00:00Z', reason, allowedDecisions: ['APPROVE', 'REJECT'],
};
const { reason: _reason, allowedDecisions: _actions, ...queueItem } = request;
const outcome = { requestRef: request.requestRef, feature: request.feature, status: 'REJECTED',
  submittedAt: request.submittedAt, decidedAt: '2026-12-04T11:00:00Z' } as const;
const queuePath = '/admin/access-control';

function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

function Location() {
  const { pathname, search } = useLocation();
  return <output aria-label="Current route">{pathname}{search}</output>;
}

function setup(options: { privileges?: string[]; detailStatus?: number; writeStatus?: number;
  queueStatus?: number; allowedDecisions?: ReviewDetail['allowedDecisions']; approval?: boolean } = {}) {
  let ref = request.requestRef;
  let decided = false;
  let ineligible = false;
  const writes: unknown[] = [];
  const pages: number[] = [];
  const detailRefs: string[] = [];
  const policyReads: string[] = [];
  const problem = { detail: 'Unmasked raw diagnostic: member@example.test' };
  vi.stubGlobal('fetch', vi.fn(async (req: Request) => {
    const { pathname, searchParams } = new URL(req.url);
    if (pathname === '/api/v1/auth/login') {
      return json({ status: 'AUTHENTICATED', accessToken: 'review-token', refreshToken: 'refresh-token', expiresIn: 900,
        user: { id: 'id_reviewer', email: 'reviewer@example.test', firstName: 'Test', lastName: 'Reviewer', roles: ['SUPER_ADMIN'] } });
    }
    expect(req.headers.get('Authorization')).toBe('Bearer review-token');
    if (pathname.endsWith('/me/access')) return json({ privileges: options.privileges ?? ['RBAC:REQUEST_REVIEW'] });
    if (pathname.endsWith('/requests')) {
      const page = Number(searchParams.get('page'));
      pages.push(page);
      if (options.queueStatus) return json(problem, options.queueStatus);
      return json({ items: page === 1 && !decided ? [{ ...queueItem, requestRef: ref }] : [], page, hasMore: page === 0 });
    }
    const match = pathname.match(/\/requests\/(id_[^/]+)(\/decision)?$/);
    if (match?.[2] && req.method === 'PUT') {
      writes.push({ ref: match[1], body: await req.json() });
      const status = options.writeStatus ?? 200;
      if (status === 200) {
        decided = true;
        return json({ ...outcome, status: options.approval ? 'APPROVED' : 'REJECTED' });
      }
      if (status === 449) ref = 'id_fresh';
      if (status === 409) ineligible = true;
      return json(problem, status);
    }
    if (match && req.method === 'GET') {
      detailRefs.push(match[1]);
      if (options.detailStatus && match[1] === request.requestRef) {
        if (options.detailStatus === 449) ref = 'id_fresh';
        return json(problem, options.detailStatus);
      }
      return json({ ...request, requestRef: ref, allowedDecisions: ineligible ? ['REJECT'] : options.allowedDecisions ?? request.allowedDecisions });
    }
    policyReads.push(pathname);
    return json(problem, 404);
  }));
  render(<MemoryRouter initialEntries={['/login']}><App /><Location /></MemoryRouter>);
  fireEvent.change(screen.getByLabelText('Email'), { target: { value: 'reviewer@example.test' } });
  fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'test-only' } });
  fireEvent.click(screen.getByRole('button', { name: 'Continue' }));
  return { pages, detailRefs, writes, policyReads };
}

async function openQueue() {
  const nav = within(await screen.findByRole('navigation', { name: 'Member navigation' }));
  fireEvent.click(await nav.findByRole('link', { name: 'Access control' }));
}

async function openReview() {
  await openQueue();
  fireEvent.click(await screen.findByRole('link', { name: 'Next page' }));
  const link = await screen.findByRole('link', { name: /Review Payment statement export/ });
  expect(screen.getByText(/Member ••42 · PAYMENT:EXPORT/)).toBeTruthy();
  expect(screen.queryByText(reason)).toBeNull();
  fireEvent.click(link);
}

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

it('shows masked queue and review details, renders the reason as text, and offers only permitted actions', async () => {
  const { policyReads } = setup({ allowedDecisions: ['REJECT'] });
  await openReview();
  const heading = await screen.findByRole('heading', { name: 'Privilege request review', level: 1 });
  expect(document.activeElement).toBe(heading);
  expect((await screen.findByText(reason)).childElementCount).toBe(0);
  expect(screen.getByText(/Member ••42 · PAYMENT:EXPORT/)).toBeTruthy();
  expect(within(screen.getByRole('main')).queryByText(/reviewer@example.test|id_old/)).toBeNull();
  expect(screen.queryByRole('button', { name: 'Approve and grant' })).toBeNull();
  expect(screen.getByRole('button', { name: 'Reject request' })).toBeTruthy();
  expect(screen.queryByRole('link', { name: /Default privileges|Assign role/ })).toBeNull();
  expect(policyReads).toEqual([]);
});

it.each(['Approve and grant', 'Reject request'] as const)('shows the recorded rejection after %s and refreshes the originating queue', async (action) => {
  const { pages, writes } = setup();
  await openReview();
  fireEvent.click(await screen.findByRole('button', { name: action }));
  expect(await screen.findByText(/Recorded decision: Rejected/)).toBeTruthy();
  expect(await screen.findByText(/No pending requests on this page/)).toBeTruthy();
  expect(screen.queryByText(/^Approved$/)).toBeNull();
  expect(pages).toEqual([0, 1, 1]);
  expect(writes).toEqual([{ ref: 'id_old', body: { decision: action === 'Approve and grant' ? 'APPROVE' : 'REJECT' } }]);
});

it('shows approval only when the server reports a committed approval', async () => {
  setup({ approval: true });
  await openReview();
  fireEvent.click(await screen.findByRole('button', { name: 'Approve and grant' }));
  expect(await screen.findByText(/Recorded decision: Approved/)).toBeTruthy();
});

it('does not show decision controls when review details are unavailable', async () => {
  const { detailRefs, writes } = setup({ detailStatus: 503 });
  await openReview();
  expect((await screen.findByRole('alert')).textContent).toMatch(/details are unavailable/i);
  expect(screen.queryByRole('button', { name: 'Approve and grant' })).toBeNull();
  expect(screen.queryByRole('button', { name: 'Reject request' })).toBeNull();
  fireEvent.click(screen.getByRole('button', { name: 'Refresh request' }));
  expect(await screen.findByRole('alert')).toBeTruthy();
  expect(detailRefs).toEqual(['id_old', 'id_old']);
  expect(writes).toEqual([]);
});

it('rechecks review eligibility after a 409 and leaves rejection available', async () => {
  const { detailRefs, writes } = setup({ writeStatus: 409 });
  await openReview();
  fireEvent.click(await screen.findByRole('button', { name: 'Approve and grant' }));
  expect((await screen.findByRole('alert')).textContent).toMatch(/no longer eligible for approval/i);
  expect(await screen.findByRole('button', { name: 'Reject request' })).toBeTruthy();
  expect(screen.queryByRole('button', { name: 'Approve and grant' })).toBeNull();
  expect(detailRefs).toEqual(['id_old', 'id_old']);
  expect(writes).toHaveLength(1);
});

it.each(['read', 'write'])('discards a 449 %s target and reloads the originating page without replay', async (stage) => {
  const { pages, detailRefs, writes } = setup(stage === 'read' ? { detailStatus: 449 } : { writeStatus: 449 });
  await openReview();
  if (stage === 'write') fireEvent.click(await screen.findByRole('button', { name: 'Approve and grant' }));
  expect(await screen.findByText(/request link expired/i)).toBeTruthy();
  expect(screen.getByLabelText('Current route').textContent).toBe(`${queuePath}?page=1`);
  expect(pages).toEqual([0, 1, 1]);
  expect(detailRefs).toEqual(['id_old']);
  const fresh = await screen.findByRole('link', { name: /Review Payment statement export/ });
  expect(fresh.getAttribute('href')).toContain('id_fresh');
  expect(writes).toHaveLength(stage === 'read' ? 0 : 1);
});

it('makes a 503 decision outcome explicitly unconfirmed and requires a fresh read before another write', async () => {
  const { detailRefs, writes } = setup({ writeStatus: 503 });
  await openReview();
  fireEvent.click(await screen.findByRole('button', { name: 'Approve and grant' }));
  expect((await screen.findByRole('alert')).textContent).toMatch(/could not confirm/i);
  expect(screen.queryByRole('button', { name: 'Reject request' })).toBeNull();
  expect(screen.queryByText(/raw diagnostic/)).toBeNull();
  expect(detailRefs).toEqual(['id_old']);
  fireEvent.click(screen.getByRole('button', { name: 'Refresh request' }));
  expect(await screen.findByRole('button', { name: 'Approve and grant' })).toBeTruthy();
  expect(detailRefs).toEqual(['id_old', 'id_old']);
  expect(writes).toHaveLength(1);
});

it('distinguishes unavailable from an empty queue and offers a read retry', async () => {
  const { pages } = setup({ queueStatus: 503 });
  await openQueue();
  expect((await screen.findByRole('alert')).textContent).toMatch(/privilege request queue is unavailable/i);
  expect(screen.queryByText(/no pending requests/i)).toBeNull();
  fireEvent.click(screen.getByRole('button', { name: 'Refresh queue' }));
  expect(await screen.findByRole('alert')).toBeTruthy();
  expect(pages).toEqual([0, 0]);
});

it('does not expose the queue via role labels or unrelated grants', async () => {
  const { pages, detailRefs, policyReads } = setup({ privileges: ['RBAC:FEATURE_READ'] });
  const nav = within(await screen.findByRole('navigation', { name: 'Member navigation' }));
  expect(await nav.findByRole('link', { name: 'Overview' })).toBeTruthy();
  expect(nav.queryByRole('link', { name: 'Access control' })).toBeNull();
  expect([pages, detailRefs, policyReads]).toEqual([[], [], []]);
});

it('shows only the role catalog without exposing the queue when only RBAC:ROLE_READ is granted', async () => {
  const { pages, detailRefs, policyReads } = setup({ privileges: ['RBAC:ROLE_READ'] });
  await openQueue();
  expect(await screen.findByRole('heading', { name: 'Role catalog' })).toBeTruthy();
  expect(screen.queryByRole('heading', { name: 'Privilege requests' })).toBeNull();
  expect(pages).toEqual([]);
  expect(detailRefs).toEqual([]);
  expect(policyReads).toEqual(['/api/v1/rbac/roles']);
});
