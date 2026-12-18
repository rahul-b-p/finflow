import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { Link, MemoryRouter, useLocation } from 'react-router-dom';
import { afterEach, expect, it, vi } from 'vitest';
import { App } from '../../App';
import type { components as Admin } from '../../api/generated/admin';
import type { components as Auth } from '../../api/generated/auth';
import type { components as Rbac } from '../../api/generated/rbac';

const credentials = { email: 'auditor@example.test', password: 'test-only' } satisfies Auth['schemas']['LoginRequest'];
const session = {
  status: 'AUTHENTICATED',
  accessToken: 'audit-token',
  refreshToken: 'audit-refresh',
  tokenType: 'Bearer',
  expiresIn: 900,
  user: { id: 'id_auditor', email: credentials.email, firstName: 'Audit', lastName: 'Reader', roles: ['ADMIN'] },
} satisfies Auth['schemas']['AuthSuccessResponse'];

const sources: Admin['schemas']['AuditSource'][] = [
  { module: 'FOUNDATION', entityTypes: ['ACCOUNT'] },
  { module: 'AUTH', entityTypes: ['FEDERATED_IDENTITY', 'TOTP_CREDENTIAL'] },
  { module: 'ADMIN', entityTypes: ['REGISTRATION_DECISION', 'LIFECYCLE_ACTION'] },
];

const actorHash = 'v1:ActorHashExample0123456789';
const revDiff = 'v1:rev-diff-1';
const revSnapshot = 'v1:rev-snapshot-2';
const revMetadata = 'v1:rev-meta-3';

const allItems: Admin['schemas']['AuditSummary'][] = [
  {
    revisionRef: revDiff,
    module: 'FOUNDATION',
    entityType: 'ACCOUNT',
    entityRef: 'v1:ent-1',
    operation: 'UPDATE',
    occurredAt: '2026-06-15T18:45:00Z',
    actorRef: actorHash,
    maskedIp: '198.51.100.0/24',
  },
  {
    revisionRef: revSnapshot,
    module: 'AUTH',
    entityType: 'TOTP_CREDENTIAL',
    entityRef: 'v1:ent-2',
    operation: 'INSERT',
    occurredAt: '2026-06-14T08:00:00Z',
  },
  {
    revisionRef: revMetadata,
    module: 'FOUNDATION',
    entityType: 'ACCOUNT',
    operation: 'UPDATE',
    occurredAt: '2026-06-13T04:15:00Z',
  },
];

const detailsByRef: Record<string, Admin['schemas']['AuditDetail']> = {
  [revDiff]: {
    ...allItems[0],
    capture: 'DIFF',
    changes: [
      {
        field: 'phone',
        before: { state: 'VALUE', displayValue: null },
        after: { state: 'MASKED' },
      },
      {
        field: 'status',
        before: { state: 'VALUE', displayValue: 'ACTIVE' },
        after: { state: 'VALUE', displayValue: 'SUSPENDED' },
      },
    ],
  },
  [revSnapshot]: {
    ...allItems[1],
    capture: 'SNAPSHOT',
    changes: [
      {
        field: 'confirmedAt',
        before: { state: 'NOT_APPLICABLE' },
        after: { state: 'NOT_CAPTURED' },
      },
    ],
  },
  [revMetadata]: {
    ...allItems[2],
    capture: 'METADATA_ONLY',
    changes: [],
  },
};

function EntryPoint({ to }: { to: string }) {
  const { pathname } = useLocation();
  return <>
    <Link to={to}>Open route</Link>
    <output aria-label="Current route">{pathname}</output>
  </>;
}

function setup({ privileges = ['ADMIN:AUDIT_READ'] }: { privileges?: string[] } = {}) {
  const revisionQueries: string[] = [];

  vi.stubGlobal('fetch', vi.fn(async (request: Request) => {
    const url = new URL(request.url);
    const key = `${request.method} ${url.pathname}`;
    if (key === 'POST /api/v1/auth/login') return Response.json(session);
    expect(request.headers.get('Authorization')).toBe(`Bearer ${session.accessToken}`);
    if (key === 'GET /api/v1/rbac/me/access') {
      return Response.json({ privileges } satisfies Rbac['schemas']['EffectiveAccess']);
    }
    if (key === 'GET /api/v1/admin/audit/sources') return Response.json(sources);
    if (key === 'GET /api/v1/admin/audit/revisions') {
      revisionQueries.push(url.search);
      const module = url.searchParams.get('module');
      const entityType = url.searchParams.get('entityType');
      const actorRef = url.searchParams.get('actorRef');
      const maskedIp = url.searchParams.get('maskedIp');
      const items = allItems.filter((item) =>
        (!module || item.module === module)
        && (!entityType || item.entityType === entityType)
        && (!actorRef || item.actorRef === actorRef)
        && (!maskedIp || item.maskedIp === maskedIp));
      return Response.json({ items } satisfies Admin['schemas']['AuditPage']);
    }
    const detailMatch = url.pathname.match(/^\/api\/v1\/admin\/audit\/revisions\/([^/]+)$/);
    if (detailMatch && request.method === 'GET') {
      const ref = decodeURIComponent(detailMatch[1]);
      if (detailsByRef[ref]) return Response.json(detailsByRef[ref]);
      return Response.json({ errorCode: 'RESOURCE_NOT_FOUND' }, { status: 404 });
    }
    throw new Error(`Unexpected request: ${key}`);
  }));

  return { revisionQueries };
}

async function enterAudit(path = '/admin/audit') {
  render(<MemoryRouter initialEntries={['/login']}><App /><EntryPoint to={path} /></MemoryRouter>);
  fireEvent.change(screen.getByLabelText('Email'), { target: { value: credentials.email } });
  fireEvent.change(screen.getByLabelText('Password'), { target: { value: credentials.password } });
  fireEvent.click(screen.getByRole('button', { name: 'Continue' }));
  await screen.findByRole('heading', { name: 'Financial overview' });
  fireEvent.click(screen.getByRole('link', { name: 'Open route' }));
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it('filters by module-scoped entities and UTC dates, preserves filters on inspect, and differentiates all field value states', async () => {
  const { revisionQueries } = setup();
  await enterAudit();

  expect(await screen.findByRole('heading', { name: 'Audit trail' })).toBeTruthy();
  const moduleSelect = screen.getByLabelText('Module') as HTMLSelectElement;
  await within(moduleSelect).findByRole('option', { name: 'AUTH' });
  const entitySelect = screen.getByLabelText('Entity') as HTMLSelectElement;
  expect(entitySelect.disabled).toBe(true);

  fireEvent.change(moduleSelect, { target: { value: 'AUTH' } });
  expect(entitySelect.disabled).toBe(false);
  expect(within(entitySelect).queryByRole('option', { name: 'ACCOUNT' })).toBeNull();
  expect(within(entitySelect).getByRole('option', { name: 'TOTP_CREDENTIAL' })).toBeTruthy();

  fireEvent.change(screen.getByLabelText('Module'), { target: { value: 'FOUNDATION' } });
  fireEvent.change(entitySelect, { target: { value: 'ACCOUNT' } });
  fireEvent.change(screen.getByLabelText('From'), { target: { value: '2026-06-16' } });
  fireEvent.change(screen.getByLabelText('To'), { target: { value: '2026-06-15' } });
  fireEvent.click(screen.getByRole('button', { name: 'Apply filters' }));
  expect(await screen.findByRole('alert')).toBeTruthy();

  fireEvent.change(screen.getByLabelText('From'), { target: { value: '2026-06-15' } });
  fireEvent.change(screen.getByLabelText('To'), { target: { value: '2026-06-15' } });
  fireEvent.change(screen.getByLabelText('Actor'), { target: { value: actorHash } });
  fireEvent.change(screen.getByLabelText('IP address'), { target: { value: '198.51.100.0/24' } });
  fireEvent.click(screen.getByRole('button', { name: 'Apply filters' }));

  await waitFor(() => expect(revisionQueries.some((q) => q.includes('entityType=ACCOUNT') && q.includes('from=2026-06-15'))).toBe(true));

  const inspectLinks = screen.getAllByRole('link', { name: 'Inspect' });
  expect(inspectLinks).toHaveLength(1);
  fireEvent.click(inspectLinks[0]);

  expect(await screen.findByRole('heading', { name: 'Revision history' })).toBeTruthy();
  expect(await screen.findByText(/Recorded null/i)).toBeTruthy();
  expect(screen.getByText(/Masked/i)).toBeTruthy();
  expect(screen.queryByRole('button', { name: /delete|edit|save/i })).toBeNull();

  fireEvent.click(screen.getByRole('link', { name: /Back to audit trail/i }));
  expect(await screen.findByRole('heading', { name: 'Audit trail' })).toBeTruthy();
  expect((screen.getByLabelText('Module') as HTMLSelectElement).value).toBe('FOUNDATION');
  expect((screen.getByLabelText('Entity') as HTMLSelectElement).value).toBe('ACCOUNT');
  expect((screen.getByLabelText('Actor') as HTMLInputElement).value).toBe(actorHash);

  fireEvent.click(screen.getByRole('button', { name: 'Reset' }));
  expect((screen.getByLabelText('Module') as HTMLSelectElement).value).toBe('');
  expect((screen.getByLabelText('Entity') as HTMLSelectElement).disabled).toBe(true);
});

it('shows legacy snapshot and metadata-only captures cleanly and denies access without AUDIT_READ', async () => {
  setup({ privileges: ['ADMIN:ACCOUNT_READ'] });
  await enterAudit('/admin/audit');
  expect(await screen.findByRole('heading', { name: 'Access denied' })).toBeTruthy();
  cleanup();

  setup();
  await enterAudit(`/admin/audit/${encodeURIComponent(revSnapshot)}`);
  expect(await screen.findByRole('heading', { name: 'Revision history' })).toBeTruthy();
  expect((await screen.findByRole('note')).textContent).toMatch(/Legacy snapshot/i);
  expect(screen.getByText(/Not applicable/i)).toBeTruthy();
  expect(screen.getByText(/Not captured/i)).toBeTruthy();
  cleanup();

  setup();
  await enterAudit(`/admin/audit/${encodeURIComponent(revMetadata)}`);
  expect(await screen.findByRole('heading', { name: 'Revision history' })).toBeTruthy();
  expect((await screen.findByRole('note')).textContent).toMatch(/Metadata-only/i);
});
