import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { Link, MemoryRouter, useLocation } from 'react-router-dom';
import { afterEach, expect, it, vi } from 'vitest';
import { App } from '../../App';
import type { components as Admin } from '../../api/generated/admin';
import type { components as Auth } from '../../api/generated/auth';
import type { components as Rbac } from '../../api/generated/rbac';

type Registration = Admin['schemas']['Registration'];
type Choice = Admin['schemas']['RegistrationChoice'];

const overviewPath = '/admin';
const peoplePath = '/admin/people';
const reviewPath = (ref: string) => `${peoplePath}/registrations/${ref}`;
const registrationsApi = '/api/v1/admin/registrations';
const overviewApi = '/api/v1/admin/overview';
const accessApi = '/api/v1/rbac/me/access';
const emptyMessage = /^No pending registrations\.?$/i;
const approveLabel = 'Approve registration';
const rejectLabel = /^Reject(?: registration)?$/i;
const applicant: Registration = {
  registrationRef: 'id_registration_test',
  applicantName: 'Avery Example',
  submittedAt: '2026-12-03T10:00:00Z',
  status: 'PENDING_APPROVAL',
};
const freshRef = 'id_registration_fresh';
const reviewApi = `${registrationsApi}/${applicant.registrationRef}`;
const decisionApi = `${reviewApi}/decision`;
const credentials = { email: 'reviewer@example.test', password: 'test-only' } satisfies Auth['schemas']['LoginRequest'];
const session = {
  status: 'AUTHENTICATED', accessToken: 'review-token', refreshToken: 'review-refresh', tokenType: 'Bearer', expiresIn: 900,
  user: { id: 'id_reviewer', email: credentials.email, firstName: 'Test', lastName: 'Reviewer', roles: ['ADMIN'] },
} satisfies Auth['schemas']['AuthSuccessResponse'];
const access = {
  privileges: ['ADMIN:REGISTRATION_READ', 'ADMIN:REGISTRATION_DECIDE', 'RBAC:ACCOUNT_APPROVAL_APPLY'],
} satisfies Rbac['schemas']['EffectiveAccess'];

function EntryPoint({ to }: { to: string }) {
  const { pathname } = useLocation();
  return <>
    <Link to={to}>Open test entry point</Link>
    <output aria-label="Current route">{pathname}</output>
  </>;
}

function setup({ empty = false, competingOutcome, expireOnWrite = false }: {
  empty?: boolean;
  competingOutcome?: Choice['outcome'];
  expireOnWrite?: boolean;
} = {}) {
  let pending = !empty;
  let ref = applicant.registrationRef;
  let result: Registration | undefined;
  const writes: unknown[] = [];
  const requests: string[] = [];
  const fetch = vi.fn(async (request: Request) => {
    const { pathname, searchParams } = new URL(request.url);
    const key = `${request.method} ${pathname}`;
    requests.push(key);
    if (key === 'POST /api/v1/auth/login') {
      expect(await request.json()).toEqual(credentials);
      return Response.json(session);
    }
    expect(request.headers.get('Authorization')).toBe(`Bearer ${session.accessToken}`);
    if (key === `GET ${accessApi}`) return Response.json(access);
    if (key === `GET ${overviewApi}`) {
      return Response.json({ pendingRegistrations: Number(pending) } satisfies Admin['schemas']['OperationsOverview']);
    }
    if (key === `GET ${registrationsApi}`) {
      expect(searchParams.has('cursor')).toBe(false);
      const page: Admin['schemas']['RegistrationPage'] = {
        items: pending ? [{ ...applicant, registrationRef: ref }] : [],
      };
      return Response.json(page);
    }
    if (key === `PUT ${decisionApi}`) {
      const body = await request.json() as Choice;
      writes.push(body);
      if (expireOnWrite) {
        ref = freshRef;
        const problem: Admin['schemas']['ProblemDetail'] = {
          status: 449, title: 'Retry With', errorCode: 'ID_DECRYPTION_FAILED',
        };
        return Response.json(problem, { status: 449, headers: { 'Content-Type': 'application/problem+json' } });
      }
      const outcome = competingOutcome ?? body.outcome;
      result ??= {
        ...applicant, status: outcome === 'APPROVED' ? 'ACTIVE' : 'REJECTED',
        decision: { outcome, decidedAt: '2026-12-04T11:00:00Z', reviewerRef: 'id_recorded_reviewer' },
      };
      pending = false;
      return Response.json(result);
    }
    if (key === `GET ${registrationsApi}/${ref}`) {
      return Response.json(result ?? { ...applicant, registrationRef: ref });
    }
    throw new Error(`Unexpected request: ${key}`);
  });
  vi.stubGlobal('fetch', fetch);
  return { requests, writes };
}

async function enter(path: string) {
  render(<MemoryRouter initialEntries={['/login']}><App /><EntryPoint to={path} /></MemoryRouter>);
  fireEvent.change(screen.getByLabelText('Email'), { target: { value: credentials.email } });
  fireEvent.change(screen.getByLabelText('Password'), { target: { value: credentials.password } });
  fireEvent.click(screen.getByRole('button', { name: 'Continue' }));
  await screen.findByRole('heading', { name: 'Financial overview' });
  fireEvent.click(screen.getByRole('link', { name: 'Open test entry point' }));
  expect(currentRoute()).toBe(path);
}

function currentRoute() {
  return screen.getByLabelText('Current route').textContent;
}

async function reviewLink(ref = applicant.registrationRef) {
  const link = await within(screen.getByRole('main')).findByRole('link', { name: /^Review\b/i });
  expect(link.getAttribute('href')).toBe(reviewPath(ref));
  return link;
}

async function expectOverviewCount(count: number) {
  await screen.findByRole('heading', { name: 'Operations overview' });
  const main = within(screen.getByRole('main'));
  expect(main.getByText(/^Awaiting approval$/i)).toBeTruthy();
  expect(await main.findByText(String(count))).toBeTruthy();
}

async function expectPeopleQueue() {
  await screen.findByRole('heading', { name: 'People', level: 1 });
  await screen.findByRole('heading', { name: 'Registration queue' });
  expect(currentRoute()).toBe(peoplePath);
}

function pressEnter(control: HTMLElement) {
  expect(control.matches('a[href], button:enabled')).toBe(true);
  expect(control.tabIndex).toBeGreaterThanOrEqual(0);
  control.focus();
  expect(document.activeElement).toBe(control);
  // jsdom dispatches key events but does not perform native Enter activation.
  if (fireEvent.keyDown(control, { key: 'Enter', code: 'Enter' })) fireEvent.click(control);
  fireEvent.keyUp(control, { key: 'Enter', code: 'Enter' });
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it('records the first approval from Overview, then refreshes the People queue and Overview count', async () => {
  const { requests, writes } = setup();
  await enter(overviewPath);
  await expectOverviewCount(1);
  fireEvent.click(await reviewLink());
  expect(currentRoute()).toBe(reviewPath(applicant.registrationRef));
  await screen.findByRole('heading', { name: 'Registration review' });
  expect(await screen.findByText(applicant.applicantName)).toBeTruthy();
  expect(screen.getByText(/^Pending approval$/i)).toBeTruthy();
  expect(screen.getByText(/default end-user privileges/i)).toBeTruthy();
  expect(writes).toEqual([]);

  fireEvent.click(screen.getByRole('button', { name: approveLabel }));
  await expectPeopleQueue();
  expect(await screen.findByText(/\bapproved\b/i)).toBeTruthy();
  expect(await screen.findByText(emptyMessage)).toBeTruthy();
  expect(screen.queryByRole('link', { name: /^Review\b/i })).toBeNull();
  const nav = within(screen.getByRole('navigation', { name: 'Admin navigation' }));
  fireEvent.click(nav.getByRole('link', { name: 'Overview' }));
  expect(currentRoute()).toBe(overviewPath);
  await expectOverviewCount(0);
  expect(writes).toEqual([{ outcome: 'APPROVED' }]);
  expect(requests).toContain(`GET ${reviewApi}`);
  expect(requests.lastIndexOf(`GET ${registrationsApi}`)).toBeGreaterThan(requests.indexOf(`PUT ${decisionApi}`));
});

it('shows the recorded rejection, not the requested approval, when another reviewer decided first', async () => {
  const { writes } = setup({ competingOutcome: 'REJECTED' });
  await enter(reviewPath(applicant.registrationRef));
  await screen.findByRole('heading', { name: 'Registration review' });
  fireEvent.click(await screen.findByRole('button', { name: approveLabel }));

  await expectPeopleQueue();
  expect(await screen.findByText(/\brejected\b/i)).toBeTruthy();
  expect(await screen.findByText(emptyMessage)).toBeTruthy();
  expect(screen.queryByText(/\bapproved\b/i)).toBeNull();
  expect(writes).toEqual([{ outcome: 'APPROVED' }]);
});

it('drops an expired decision reference and reloads the queue without replaying the write', async () => {
  const { requests, writes } = setup({ expireOnWrite: true });
  await enter(peoplePath);
  await expectPeopleQueue();
  fireEvent.click(await reviewLink());
  fireEvent.click(await screen.findByRole('button', { name: approveLabel }));

  await expectPeopleQueue();
  expect((await screen.findByRole('alert')).textContent).toMatch(/expired|no longer usable/i);
  expect(screen.queryByRole('button', { name: approveLabel })).toBeNull();
  expect(screen.queryByRole('button', { name: rejectLabel })).toBeNull();
  expect(screen.queryByText(/\bapproved\b/i)).toBeNull();
  await reviewLink(freshRef);
  expect(writes).toEqual([{ outcome: 'APPROVED' }]);
  expect(requests.filter((key) => key.startsWith('PUT '))).toEqual([`PUT ${decisionApi}`]);
  expect(requests.filter((key) => key.startsWith(`GET ${registrationsApi}/`))).toEqual([`GET ${reviewApi}`]);
});

it('shows a real empty People queue without review actions or an error', async () => {
  const { requests, writes } = setup({ empty: true });
  await enter(peoplePath);
  await expectPeopleQueue();
  expect(await screen.findByText(emptyMessage)).toBeTruthy();
  expect(screen.queryByRole('alert')).toBeNull();
  expect(screen.queryByRole('link', { name: /^Review\b/i })).toBeNull();
  expect(requests).toContain(`GET ${registrationsApi}`);
  expect(writes).toEqual([]);
});

it('supports keyboard review and rejection and returns focus to People or its decision feedback', async () => {
  const { writes } = setup();
  await enter(peoplePath);
  await expectPeopleQueue();
  pressEnter(await reviewLink());
  const reviewHeading = await screen.findByRole('heading', { name: 'Registration review', level: 1 });
  await waitFor(() => expect(document.activeElement).toBe(reviewHeading));
  pressEnter(await screen.findByRole('button', { name: rejectLabel }));

  await expectPeopleQueue();
  const feedback = await screen.findByText(/\brejected\b/i);
  const peopleHeading = screen.getByRole('heading', { name: 'People', level: 1 });
  await waitFor(() => expect([peopleHeading, feedback]).toContain(document.activeElement));
  expect(writes).toEqual([{ outcome: 'REJECTED' }]);
});
