import { useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { apiClient } from '../../api/apiClient';
import type { components } from '../../api/generated/auth';
import { useAuth, type WorkspaceSession } from '../../context/AuthContext';
import { WorkspaceLayout } from '../../WorkspaceLayout';
import { MfaCodeForm } from './MfaCodeForm';

type Setup = components['schemas']['MfaSetupResponse'];

export function MfaSetupPage() {
  const { state } = useAuth();
  return state.kind === 'signed-in' ? <MfaEnrollment session={state.session} /> : null;
}

function MfaEnrollment({ session }: { session: WorkspaceSession }) {
  const [setup, setSetup] = useState<Setup | null>(null);
  const [enabled, setEnabled] = useState(false);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState('');
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => { heading.current?.focus(); }, []);

  const headers = { Authorization: `Bearer ${session.accessToken}` };

  async function startSetup() {
    if (pending) return;
    setPending(true);
    setError('');
    try {
      const { data, response } = await apiClient.POST('/api/v1/auth/mfa/setup', { headers });
      if (response.status !== 200 || !data?.secret || !data.qrCodeUri) {
        setError('Setup is unavailable right now. Try again shortly.');
      } else {
        setSetup(data);
      }
    } catch {
      setError('Setup is unavailable right now. Try again shortly.');
    } finally {
      setPending(false);
    }
  }

  async function confirm(code: string) {
    if (!setup || pending) return;
    setPending(true);
    setError('');
    try {
      const { response } = await apiClient.POST('/api/v1/auth/mfa/confirm', { headers, body: { code } });
      if (response.status === 200) {
        setSetup(null);
        setEnabled(true);
        heading.current?.focus();
      } else if (response.status === 400) {
        setError('That code is invalid or expired. Check your setup key and enter a current code.');
      } else {
        setError('Confirmation is unavailable right now. Try again shortly.');
      }
    } catch {
      setError('Confirmation is unavailable right now. Try again shortly.');
    } finally {
      setPending(false);
    }
  }

  return (
    <WorkspaceLayout workspace="Member workspace" activePage="Account security">
      <div className="workspace-intro">
        <p className="workspace-eyebrow">Account security</p>
        <h1 ref={heading} tabIndex={-1}>Set up authenticator</h1>
        <p>Add a setup key to your authenticator app and confirm with a six-digit code.</p>
      </div>
      <section className="workspace-card workspace-mfa" aria-labelledby="mfa-setup-title">
        <h2 id="mfa-setup-title">Manual setup</h2>
        {enabled ? (
          <p className="workspace-mfa-notice" role="status">Multi-factor authentication is enabled.</p>
        ) : setup ? (
          <>
            <p>In your authenticator, add a time-based account for FinFlow using this key. Keep it private.</p>
            <p className="workspace-mfa-notice"><code>{setup.secret}</code></p>
            <details>
              <summary>Show authenticator pairing URI</summary>
              <code>{setup.qrCodeUri}</code>
            </details>
            <MfaCodeForm onCode={confirm} pending={pending} error={error} action="Confirm setup" focusCode />
          </>
        ) : (
          <>
            <p>Generate a setup key to begin, then confirm it with a code from your authenticator.</p>
            {error && <p className="workspace-error" role="alert">{error}</p>}
            <button className="workspace-primary" type="button" onClick={startSetup} disabled={pending}>
              {pending ? 'Preparing setup…' : 'Set up MFA'}
            </button>
          </>
        )}
        <Link to="/">Back to overview</Link>
      </section>
    </WorkspaceLayout>
  );
}
