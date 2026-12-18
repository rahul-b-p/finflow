import { useEffect, useRef, useState } from 'react';
import { Link, Navigate, useLocation, useNavigate } from 'react-router-dom';
import { apiClient } from '../../api/apiClient';
import type { components } from '../../api/generated/auth';
import { useAuth } from '../../context/AuthContext';
import { WorkspaceLayout } from '../../WorkspaceLayout';

function callbackBody(search: string): components['schemas']['OAuth2CallbackRequest'] | null {
  const params = new URLSearchParams(search);
  const [code, ...extraCodes] = params.getAll('code');
  const [state, ...extraStates] = params.getAll('state');
  return !params.has('error') && code?.trim() && state?.trim() && !extraCodes.length && !extraStates.length
    ? { code, state } : null;
}

function exchange(body: components['schemas']['OAuth2CallbackRequest']) {
  return apiClient.POST('/api/v1/auth/oauth2/google/callback', { body, referrerPolicy: 'no-referrer' });
}

const failed = 'Google sign-in could not be completed. Return to sign in and try again.';

export function GoogleCallbackPage() {
  const { state, acceptSignIn } = useAuth();
  const { pathname, search } = useLocation();
  const navigate = useNavigate();
  const [body] = useState(() => callbackBody(search));
  const [message, setMessage] = useState(body ? '' : failed);
  const [pendingApproval, setPendingApproval] = useState(false);
  const request = useRef<ReturnType<typeof exchange> | null>(null);

  useEffect(() => {
    if (search) navigate(pathname, { replace: true });
  }, [navigate, pathname, search]);

  useEffect(() => {
    if (!body || state.kind !== 'signed-out') return;
    // The server consumes the attempt once; effect re-runs must reuse the original request.
    const result = request.current ??= exchange(body);
    let current = true;
    void result.then(({ response, data, error }) => {
      if (!current) return;
      if (response.status === 201 && data?.status === 'PENDING_APPROVAL') setPendingApproval(true);
      else if (response.status === 200 && data && data.status !== 'PENDING_APPROVAL' && acceptSignIn(data)) return;
      else if (response.status === 403) {
        setMessage(error?.type === 'https://finflow.internal/errors/account-pending-approval'
          ? 'This account is awaiting administrator approval.'
          : 'This account cannot sign in. Contact your administrator for help.');
      } else if (response.status === 429) {
        setMessage('Too many authenticator attempts. Wait for the cooldown to end, then start sign-in again.');
      } else setMessage(failed);
    }).catch(() => { if (current) setMessage(failed); });
    return () => { current = false; };
  }, [acceptSignIn, body, state.kind]);

  if (state.kind === 'signed-in') return <Navigate to="/" replace />;
  if (state.kind === 'enrollment') return <Navigate to="/mfa/enroll" replace />;
  if (state.kind === 'challenge' || state.kind === 'challenge-ended') return <Navigate to="/mfa" replace />;

  return (
    <WorkspaceLayout workspace="Sign-in workspace" activePage="Sign in">
      <div className="workspace-intro">
        <p className="workspace-eyebrow">Account access</p>
        <h1>{pendingApproval ? 'Awaiting approval' : message ? 'Google sign-in unavailable' : 'Signing in with Google'}</h1>
      </div>
      <section className="workspace-card workspace-approval" aria-label="Google sign-in status">
        {pendingApproval ? <p role="status">You can sign in once an administrator approves your account.</p>
          : message ? <p className="workspace-error" role="alert">{message}</p>
          : <p role="status">Checking your Google sign-in…</p>}
        {(pendingApproval || message) && <Link to="/login">Return to sign in</Link>}
      </section>
    </WorkspaceLayout>
  );
}
