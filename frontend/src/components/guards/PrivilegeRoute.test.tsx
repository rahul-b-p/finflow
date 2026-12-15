import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import { Link, MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, expect, it, vi } from 'vitest';
import { AuthProvider, useAuth } from '../../context/AuthContext';
import { EffectiveAccessProvider, useEffectiveAccess } from '../../context/EffectiveAccessContext';
import { accessControlNavItem, WorkspaceNavigation } from '../../WorkspaceLayout';
import { PrivilegeRoute } from './PrivilegeRoute';

function SessionControls() {
  const { acceptSignIn, clear } = useAuth();
  function signIn(id: string) {
    acceptSignIn({ status: 'AUTHENTICATED', accessToken: `token-${id}`, refreshToken: `refresh-${id}`,
      tokenType: 'Bearer', expiresIn: 900, user: { id: `id_${id}`, email: 'test@example.test', firstName: 'Test', lastName: 'User', roles: ['SUPER_ADMIN'] } });
  }
  return <><button onClick={() => signIn('first')}>First session</button><button onClick={() => signIn('second')}>Second session</button>
    <button onClick={clear}>Sign out</button></>;
}

function Review() {
  const { revalidateAfterResponse } = useEffectiveAccess();
  return <><h1>Protected review</h1><button onClick={() => void revalidateAfterResponse(new Response(null, { status: 403 }))}>
    Simulate permission drift
  </button></>;
}

function setup() {
  render(<MemoryRouter initialEntries={['/review']}><AuthProvider><SessionControls />
    <EffectiveAccessProvider>
      <Link to="/review">Enter review</Link><Link to="/other">Leave review</Link>
      <WorkspaceNavigation label="Admin navigation" items={[accessControlNavItem]} />
      <Routes>
        <Route element={<PrivilegeRoute required="RBAC:REQUEST_REVIEW" />}>
          <Route path="/review" element={<Review />} />
        </Route>
        <Route path="/other" element={<h1>Other page</h1>} />
      </Routes>
    </EffectiveAccessProvider>
  </AuthProvider></MemoryRouter>);
  fireEvent.click(screen.getByRole('button', { name: 'First session' }));
}

function result(privileges: string[], status = 200) {
  return new Response(JSON.stringify({ privileges }), { status, headers: { 'Content-Type': 'application/json' } });
}

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

it('denies access without the required capability even when the displayed role is Super Admin', async () => {
  vi.stubGlobal('fetch', vi.fn(async () => result(['RBAC:FEATURE_READ'])));
  setup();
  expect((await screen.findByRole('alert')).textContent).toMatch(/access denied/i);
  expect(screen.queryByText('Protected review')).toBeNull();
  expect(screen.queryByRole('link', { name: 'Access control' })).toBeNull();
});

it('revalidates permission drift without ending the session and removes the admin affordance', async () => {
  vi.stubGlobal('fetch', vi.fn()
    .mockResolvedValueOnce(result(['RBAC:REQUEST_REVIEW']))
    .mockResolvedValueOnce(result([])));
  setup();
  expect(await screen.findByRole('link', { name: 'Access control' })).toBeTruthy();
  fireEvent.click(screen.getByRole('button', { name: 'Simulate permission drift' }));
  expect((await screen.findByRole('alert')).textContent).toMatch(/access denied/i);
  expect(screen.queryByRole('link', { name: 'Access control' })).toBeNull();
});

it('fails closed when access is unavailable and can retry in-app', async () => {
  vi.stubGlobal('fetch', vi.fn().mockResolvedValueOnce(result([], 503)).mockResolvedValueOnce(result(['RBAC:REQUEST_REVIEW'])));
  setup();
  expect((await screen.findByRole('alert')).textContent).toMatch(/unavailable/i);
  fireEvent.click(screen.getByRole('button', { name: 'Refresh access' }));
  expect(await screen.findByText('Protected review')).toBeTruthy();
});

it('does not keep old grants while entering a route, and reflects revocation without sign-in', async () => {
  let privileges = ['RBAC:REQUEST_REVIEW'];
  vi.stubGlobal('fetch', vi.fn(async () => result(privileges)));
  setup();
  expect(await screen.findByText('Protected review')).toBeTruthy();
  fireEvent.click(screen.getByRole('link', { name: 'Leave review' }));
  privileges = [];
  fireEvent.click(screen.getByRole('link', { name: 'Enter review' }));
  expect(screen.queryByText('Protected review')).toBeNull();
  expect((await screen.findByRole('alert')).textContent).toMatch(/access denied/i);
});

it('clears capabilities on sign-out and ignores a late response from a replaced session', async () => {
  let answerFirst!: (response: Response) => void;
  vi.stubGlobal('fetch', vi.fn((request: Request) => request.headers.get('Authorization') === 'Bearer token-first'
    ? new Promise<Response>((resolve) => { answerFirst = resolve; }) : Promise.resolve(result([]))));
  setup();
  expect(screen.getByRole('status').textContent).toMatch(/checking/i);
  fireEvent.click(screen.getByRole('button', { name: 'Second session' }));
  expect((await screen.findByRole('alert')).textContent).toMatch(/access denied/i);
  await act(async () => { answerFirst(result(['RBAC:REQUEST_REVIEW'])); });
  expect(screen.queryByText('Protected review')).toBeNull();
  fireEvent.click(screen.getByRole('button', { name: 'Sign out' }));
  expect(screen.queryByText('Protected review')).toBeNull();
});
