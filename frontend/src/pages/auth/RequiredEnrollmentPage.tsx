import { useEffect, useRef, useState } from 'react';
import { Link, Navigate } from 'react-router-dom';
import { apiClient } from '../../api/apiClient';
import { useAuth } from '../../context/AuthContext';
import { WorkspaceLayout } from '../../WorkspaceLayout';
import { MfaCodeForm } from './MfaCodeForm';

function extractSecret(otpauthUri: string): string {
  try {
    return new URLSearchParams(new URL(otpauthUri).search).get('secret') ?? '';
  } catch {
    return '';
  }
}

export function RequiredEnrollmentPage() {
  const { state, completeChallenge, endChallenge, clear } = useAuth();
  const [otpauthUri, setOtpauthUri] = useState('');
  const [loadingSetup, setLoadingSetup] = useState(false);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState('');
  const [cooldownSeconds, setCooldownSeconds] = useState<number | null>(null);
  const startedToken = useRef<string | null>(null);
  const heading = useRef<HTMLHeadingElement>(null);

  useEffect(() => {
    heading.current?.focus();
  }, []);

  const enrollmentToken = state.kind === 'enrollment' ? state.enrollment.enrollmentToken : null;
  const expiresAt = state.kind === 'enrollment' ? state.expiresAt : 0;

  useEffect(() => {
    if (!enrollmentToken || startedToken.current === enrollmentToken) return;
    startedToken.current = enrollmentToken;
    let active = true;
    setLoadingSetup(true);
    setError('');

    void apiClient.POST('/api/v1/auth/mfa/enrollment/setup', {
      body: { enrollmentToken },
      cache: 'no-store',
    }).then(({ data, response }) => {
      if (!active) return;
      if (response.status === 200 && data?.otpauthUri) {
        setOtpauthUri(data.otpauthUri);
      } else if (response.status === 401) {
        endChallenge();
      } else if (response.status === 429) {
        const retry = Number(response.headers.get('Retry-After'));
        const seconds = Number.isInteger(retry) && retry >= 1 ? retry : 300;
        setCooldownSeconds(seconds);
        setError(`Too many authenticator attempts. Wait ${seconds} seconds before signing in again.`);
      } else {
        setError('Unable to prepare authenticator setup right now. Return to sign in and try again.');
      }
    }).catch(() => {
      if (active) setError('Unable to prepare authenticator setup right now. Return to sign in and try again.');
    }).finally(() => {
      if (active) setLoadingSetup(false);
    });

    return () => { active = false; };
  }, [enrollmentToken, endChallenge]);

  async function confirm(code: string) {
    if (state.kind !== 'enrollment' || pending) return;
    if (expiresAt <= Date.now()) {
      endChallenge();
      return;
    }
    setError('');
    setPending(true);
    try {
      const { data, response } = await apiClient.POST('/api/v1/auth/mfa/enrollment/confirm', {
        body: { enrollmentToken: state.enrollment.enrollmentToken, code },
        cache: 'no-store',
      });
      if (response.status === 400) {
        setError('That code is invalid or expired. Enter a current code from your authenticator.');
      } else if (response.status === 401) {
        endChallenge();
      } else if (response.status === 409) {
        setError('Two-factor authentication is already active. Return to sign in.');
      } else if (response.status === 429) {
        const retry = Number(response.headers.get('Retry-After'));
        const seconds = Number.isInteger(retry) && retry >= 1 ? retry : 300;
        setCooldownSeconds(seconds);
        setError(`Too many incorrect codes. Wait ${seconds} seconds before signing in again.`);
      } else if (response.status !== 200 || !data || !completeChallenge(data)) {
        setError('Verification is unavailable right now. Try again shortly.');
      }
    } catch {
      setError('Verification is unavailable right now. Try again shortly.');
    } finally {
      setPending(false);
    }
  }

  if (state.kind === 'signed-in') return <Navigate to="/" replace />;
  if (state.kind === 'signed-out') return <Navigate to="/login" replace />;
  if (state.kind === 'challenge') return <Navigate to="/mfa" replace />;

  const manualSecret = otpauthUri ? extractSecret(otpauthUri) : '';

  return (
    <WorkspaceLayout workspace="Sign-in workspace" activePage="Sign in">
      <div className="workspace-intro">
        <p className="workspace-eyebrow">Account access</p>
        <h1 ref={heading} tabIndex={-1}>Set up authenticator</h1>
        <p>Add the setup key to an authenticator app and enter a verification code.</p>
      </div>

      <section className="workspace-card workspace-mfa" aria-labelledby="enroll-setup-title">
        <h2 id="enroll-setup-title">Manual setup</h2>

        {state.kind === 'challenge-ended' ? (
          <p className="workspace-error" role="alert">
            This enrollment step expired or is no longer valid. Sign in again to start setup.
          </p>
        ) : cooldownSeconds !== null ? (
          <p className="workspace-error" role="alert">{error}</p>
        ) : (
          <>
            {loadingSetup && !otpauthUri ? (
              <p role="status">Preparing authenticator setup…</p>
            ) : manualSecret ? (
              <p className="workspace-callout" role="note">
                Setup key: <strong className="audit-mono">{manualSecret}</strong>
              </p>
            ) : null}

            <MfaCodeForm
              onCode={confirm}
              pending={pending || loadingSetup || !otpauthUri}
              error={error}
              action="Confirm setup"
            />
          </>
        )}

        <Link to="/login" replace onClick={clear}>Back to sign in</Link>
      </section>
    </WorkspaceLayout>
  );
}
