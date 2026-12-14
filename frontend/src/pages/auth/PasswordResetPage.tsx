import { useEffect, useRef, useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { apiClient } from '../../api/apiClient';
import { WorkspaceLayout } from '../../WorkspaceLayout';

const passwordPattern = '(?=.*[a-z])(?=.*[A-Z])(?=.*[0-9])(?=.*[@$!%*?&])[A-Za-z0-9@$!%*?&]{8,}';
const unavailable = 'Password reset is unavailable right now. Try again shortly.';

export function PasswordResetPage() {
  const [stage, setStage] = useState<'request' | 'confirm' | 'done'>('request');
  const [email, setEmail] = useState('');
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');
  const [pending, setPending] = useState(false);
  const [cooldown, setCooldown] = useState<{ seconds: number; until: number } | null>(null);
  const doneHeading = useRef<HTMLHeadingElement>(null);

  useEffect(() => {
    if (stage === 'done') doneHeading.current?.focus();
  }, [stage]);

  async function requestCode(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending) return;
    const submittedEmail = String(new FormData(event.currentTarget).get('email')).trim();
    setError('');
    setPending(true);
    try {
      const { data, response } = await apiClient.POST('/api/v1/auth/password-reset/request', {
        body: { email: submittedEmail },
        cache: 'no-store',
      });
      if (response.status === 200 && typeof data?.message === 'string') {
        setEmail(submittedEmail);
        setNotice(data.message);
        setStage('confirm');
      } else {
        setError(unavailable);
      }
    } catch {
      setError(unavailable);
    } finally {
      setPending(false);
    }
  }

  async function confirmReset(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending) return;
    const form = new FormData(event.currentTarget);
    const submittedEmail = String(form.get('email')).trim();
    setError('');
    setPending(true);
    try {
      const { response } = await apiClient.POST('/api/v1/auth/password-reset/confirm', {
        body: {
          email: submittedEmail,
          otp: String(form.get('otp')).trim(),
          newPassword: String(form.get('newPassword')),
        },
        cache: 'no-store',
      });
      if (response.status === 200) {
        setStage('done');
      } else if (response.status === 400) {
        setError('That verification code is invalid or expired, or the password does not meet requirements.');
      } else if (response.status === 429) {
        const retryAfter = Number(response.headers.get('Retry-After'));
        const seconds = Number.isInteger(retryAfter) && retryAfter >= 1 && retryAfter <= 300 ? retryAfter : 300;
        setCooldown({ seconds, until: Date.now() + seconds * 1000 });
      } else {
        setError(unavailable);
      }
    } catch {
      setError(unavailable);
    } finally {
      setPending(false);
    }
  }

  return (
    <WorkspaceLayout workspace="Sign-in workspace" activePage="Password recovery">
      <div className="workspace-intro">
        <p className="workspace-eyebrow">Account access</p>
        {stage === 'done' ? (
          <>
            <h1 ref={doneHeading} tabIndex={-1}>Password updated</h1>
            <p>All active sessions have been signed out.</p>
          </>
        ) : (
          <>
            <h1>Reset your password</h1>
            <p>Request a one-time verification code and choose a new password.</p>
          </>
        )}
      </div>
      <section className="workspace-card" aria-labelledby="password-reset-title">
        {stage === 'done' ? (
          <>
            <h2 id="password-reset-title">Recovery complete</h2>
            <p role="status">Your password has been updated and all existing sessions have been signed out.</p>
            <Link className="workspace-primary" to="/login">Sign in</Link>
          </>
        ) : stage === 'request' ? (
          <>
            <h2 id="password-reset-title">Request reset code</h2>
            <form className="workspace-form" onSubmit={requestCode} aria-busy={pending}>
              <label>Email<input type="email" name="email" defaultValue={email} autoComplete="email" required /></label>
              {error && <p className="workspace-error" role="alert">{error}</p>}
              <div className="workspace-form-actions">
                <button className="workspace-primary" type="submit" disabled={pending}>
                  {pending ? 'Sending…' : 'Send reset code'}
                </button>
                <button className="workspace-secondary" type="button" onClick={() => { setError(''); setStage('confirm'); }}>
                  I already have a code
                </button>
              </div>
            </form>
            <Link to="/login">Back to sign in</Link>
          </>
        ) : (
          <>
            <h2 id="password-reset-title">Confirm password reset</h2>
            {notice && <p role="status">{notice}</p>}
            {cooldown ? (
              <ResetCooldown {...cooldown} onEnd={() => setCooldown(null)} />
            ) : (
              <form className="workspace-form" onSubmit={confirmReset} aria-busy={pending}>
                <label>Email<input type="email" name="email" defaultValue={email} autoComplete="email" required /></label>
                <label>
                  Verification code
                  <input name="otp" inputMode="numeric" autoComplete="one-time-code" minLength={6} maxLength={6} pattern="^[0-9]{6}$" required />
                </label>
                <label>
                  New password
                  <input type="password" name="newPassword" autoComplete="new-password" minLength={8} pattern={passwordPattern} aria-describedby="reset-password-help" required />
                </label>
                <p id="reset-password-help" className="workspace-form-hint">
                  Use at least 8 characters, including uppercase and lowercase letters, a number, and one of @ $ ! % * ? &amp;.
                </p>
                {error && <p className="workspace-error" role="alert">{error}</p>}
                <div className="workspace-form-actions">
                  <button className="workspace-primary" type="submit" disabled={pending}>
                    {pending ? 'Resetting…' : 'Reset password'}
                  </button>
                  <button className="workspace-secondary" type="button" onClick={() => { setError(''); setNotice(''); setStage('request'); }}>
                    Request a new code
                  </button>
                </div>
              </form>
            )}
            <Link to="/login">Back to sign in</Link>
          </>
        )}
      </section>
    </WorkspaceLayout>
  );
}

function ResetCooldown({ seconds, until, onEnd }: { seconds: number; until: number; onEnd: () => void }) {
  const [left, setLeft] = useState(() => Math.max(0, Math.ceil((until - Date.now()) / 1000)));

  useEffect(() => {
    if (left <= 0) {
      onEnd();
      return;
    }
    const timer = window.setInterval(() => {
      const next = Math.max(0, Math.ceil((until - Date.now()) / 1000));
      setLeft(next);
      if (next <= 0) onEnd();
    }, 1000);
    return () => window.clearInterval(timer);
  }, [left, until, onEnd]);

  return (
    <>
      <p className="workspace-error" role="alert">Too many incorrect codes. Wait {seconds} seconds before trying again.</p>
      <p role="timer">Time remaining: {left} {left === 1 ? 'second' : 'seconds'}</p>
    </>
  );
}
