import { useEffect, useRef, useState } from 'react';
import { Link, Navigate } from 'react-router-dom';
import { apiClient } from '../../api/apiClient';
import { useAuth } from '../../context/AuthContext';
import { WorkspaceLayout } from '../../WorkspaceLayout';
import { MfaCodeForm } from './MfaCodeForm';

export function MfaChallengePage() {
  const { state, completeChallenge, endChallenge, clear } = useAuth();
  const [pending, setPending] = useState(false);
  const [error, setError] = useState('');
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => { heading.current?.focus(); }, []);

  async function verify(code: string) {
    if (state.kind !== 'challenge' || pending) return;
    if (state.expiresAt <= Date.now()) {
      endChallenge();
      return;
    }
    setError('');
    setPending(true);
    try {
      const { data, response } = await apiClient.POST('/api/v1/auth/mfa/verify', {
        body: { mfaToken: state.challenge.mfaToken, code },
      });
      if (response.status === 400) {
        setError('That code is invalid or expired. Enter a current code from your authenticator.');
      } else if (response.status === 401) {
        endChallenge();
      } else if (response.status === 429) {
        const seconds = Number(response.headers.get('Retry-After'));
        endChallenge(Number.isInteger(seconds) && seconds >= 1 && seconds <= 300 ? seconds : 300);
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
  if (state.kind === 'enrollment') return <Navigate to="/mfa/enroll" replace />;
  if (state.kind === 'signed-out') return <Navigate to="/login" replace />;

  return (
    <WorkspaceLayout workspace="Sign-in workspace" activePage="Sign in">
      <div className="workspace-intro">
        <p className="workspace-eyebrow">Account access</p>
        <h1 ref={heading} tabIndex={-1}>Verify your identity</h1>
        <p>Enter the six-digit code from your authenticator.</p>
      </div>
      <section className="workspace-card workspace-mfa" aria-labelledby="mfa-challenge-title">
        <h2 id="mfa-challenge-title">Two-factor verification</h2>
        {state.kind === 'challenge' ? (
          <MfaCodeForm onCode={verify} pending={pending} error={error} action="Verify and continue" />
        ) : state.cooldown ? (
          <ChallengeCooldown {...state.cooldown} onRestart={clear} />
        ) : (
          <p className="workspace-error" role="alert">This verification request expired or is no longer valid. Sign in again to get a new one.</p>
        )}
        {(state.kind === 'challenge' || !state.cooldown) && (
          <Link to="/login" replace onClick={clear}>Back to sign in</Link>
        )}
      </section>
    </WorkspaceLayout>
  );
}

function ChallengeCooldown({ seconds, until, onRestart }: { seconds: number; until: number; onRestart: () => void }) {
  const remaining = () => Math.max(0, Math.ceil((until - Date.now()) / 1000));
  const [left, setLeft] = useState(remaining);
  const coolingDown = left > 0;

  useEffect(() => {
    if (!coolingDown) return;
    const timer = window.setInterval(() => setLeft(Math.max(0, Math.ceil((until - Date.now()) / 1000))), 1000);
    return () => window.clearInterval(timer);
  }, [until, coolingDown]);

  return coolingDown ? (
    <>
      <p className="workspace-error" role="alert">Too many incorrect codes. Wait {seconds} seconds before signing in again.</p>
      <p role="timer">Time remaining: {left} {left === 1 ? 'second' : 'seconds'}</p>
    </>
  ) : (
    <>
      <p role="status">You can now sign in again to get a new verification request.</p>
      <Link to="/login" replace onClick={onRestart}>Back to sign in</Link>
    </>
  );
}
