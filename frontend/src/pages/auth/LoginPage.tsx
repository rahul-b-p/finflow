import { useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { apiClient } from '../../api/apiClient';
import { useAuth } from '../../context/AuthContext';
import { WorkspaceLayout } from '../../WorkspaceLayout';

export function LoginPage() {
  const { acceptSignIn } = useAuth();
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState('');

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending) return;
    const form = new FormData(event.currentTarget);
    setMessage('');
    setPending(true);

    try {
      const { data, error, response } = await apiClient.POST('/api/v1/auth/login', {
        body: { email: String(form.get('email')).trim(), password: String(form.get('password')) },
        cache: 'no-store',
      });

      if (response.status === 401) setMessage('The email or password is incorrect.');
      else if (response.status === 403) setMessage(error?.type === 'https://finflow.internal/errors/account-pending-approval'
        ? 'This account is awaiting administrator approval. You can sign in once it is approved.'
        : 'This account cannot sign in. Contact your administrator for help.');
      else if (!data || !acceptSignIn(data)) setMessage('Sign-in is unavailable right now. Try again shortly.');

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
          <div className="workspace-form">
            <a href="/api/v1/auth/oauth2/google">Continue with Google</a>
          </div>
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
          <p><Link to="/password-reset">Forgot password?</Link></p>
          <Link to="/register">Create account</Link>
        </aside>
      </div>
    </WorkspaceLayout>
  );
}
