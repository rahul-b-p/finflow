import { useState, type FormEvent } from 'react';
import createClient from 'openapi-fetch';
import type { components, paths } from './api/generated/auth';
import { WorkspaceLayout } from './WorkspaceLayout';

const client = createClient<paths>({
  baseUrl: window.location.origin,
  fetch: (request) => fetch(request),
});

export interface WorkspaceSession {
  user: Pick<components['schemas']['UserProfileResponse'], 'firstName' | 'lastName'>;
  expiresAt: number;
}

export function LoginPage({ onSignIn }: { onSignIn: (session: WorkspaceSession) => void }) {
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState('');

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending) return;
    const form = new FormData(event.currentTarget);
    setMessage('');
    setPending(true);

    try {
      const { data, response } = await client.POST('/api/v1/auth/login', {
        body: { email: String(form.get('email')).trim(), password: String(form.get('password')) },
        cache: 'no-store',
      });

      if (response.status === 401) setMessage('The email or password is incorrect.');
      else if (response.status === 403) setMessage('This account cannot sign in. Contact your administrator for help.');
      else if (data?.status === 'MFA_REQUIRED') setMessage('This account requires an authenticator code. Verification is not available in this app yet.');
      else if (data?.status === 'AUTHENTICATED' && data.accessToken && data.user && Number.isFinite(data.expiresIn) && data.expiresIn > 0) {
        const { firstName, lastName } = data.user;
        onSignIn({ user: { firstName, lastName }, expiresAt: Date.now() + data.expiresIn * 1000 });
      } else setMessage('Sign-in is unavailable right now. Try again shortly.');
    } catch {
      setMessage('Sign-in is unavailable right now. Try again shortly.');
    } finally {
      setPending(false);
    }
  }

  return (
    <WorkspaceLayout workspace="Sign-in workspace" activePage="Sign in">
      <div className="workspace-intro">
        <p className="workspace-eyebrow">Account access</p>
        <h1>Welcome back</h1>
        <p>Sign in to your FinFlow workspace.</p>
      </div>
      <div className="workspace-grid">
        <section className="workspace-card" aria-labelledby="sign-in-title">
          <h2 id="sign-in-title">Sign in</h2>
          <form className="workspace-form" onSubmit={submit} aria-busy={pending}>
            <label>Email<input type="email" name="email" autoComplete="username" required /></label>
            <label>Password<input type="password" name="password" autoComplete="current-password" required /></label>
            {message && <p className="workspace-error" role="alert">{message}</p>}
            <button className="workspace-primary" type="submit" disabled={pending}>{pending ? 'Signing in…' : 'Continue'}</button>
          </form>
        </section>
        <aside className="workspace-card" aria-labelledby="account-access-title">
          <p className="workspace-eyebrow">Details</p>
          <h2 id="account-access-title">Account access</h2>
          <p>Use the email address for your approved FinFlow account. If you can’t access your account, contact your administrator.</p>
        </aside>
      </div>
    </WorkspaceLayout>
  );
}
