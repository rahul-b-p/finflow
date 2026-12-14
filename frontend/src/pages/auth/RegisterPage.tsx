import { useEffect, useRef, useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { apiClient } from '../../api/apiClient';
import { WorkspaceLayout } from '../../WorkspaceLayout';

const passwordPattern = '(?=.*[a-z])(?=.*[A-Z])(?=.*[0-9])(?=.*[@$!%*?&])[A-Za-z0-9@$!%*?&]{8,}';
const unavailable = 'Registration is unavailable right now. Try again shortly.';

export function RegisterPage() {
  const [submitting, setSubmitting] = useState(false);
  const [awaitingApproval, setAwaitingApproval] = useState(false);
  const [message, setMessage] = useState('');
  const approvalHeading = useRef<HTMLHeadingElement>(null);

  useEffect(() => {
    if (awaitingApproval) approvalHeading.current?.focus();
  }, [awaitingApproval]);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitting) return;

    const form = new FormData(event.currentTarget);
    const phone = String(form.get('phone')).trim();
    setMessage('');
    setSubmitting(true);

    try {
      const { data, response } = await apiClient.POST('/api/v1/auth/register', {
        body: {
          firstName: String(form.get('firstName')).trim(),
          lastName: String(form.get('lastName')).trim(),
          email: String(form.get('email')).trim(),
          password: String(form.get('password')),
          ...(phone && { phone }),
        },
      });

      if (response.status === 201 && data?.status === 'PENDING_APPROVAL' && typeof data.message === 'string') {
        setAwaitingApproval(true);
      } else if (response.status === 409) {
        setMessage('An account with this email address already exists. Use a different email address or sign in.');
      } else if (response.status === 400) {
        setMessage('Check your registration details and try again.');
      } else {
        setMessage(unavailable);
      }
    } catch {
      setMessage(unavailable);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <WorkspaceLayout workspace="Sign-in workspace" activePage="Create account">
      <div className="workspace-intro">
        <p className="workspace-eyebrow">Account access</p>
        {awaitingApproval ? (
          <>
            <h1 ref={approvalHeading} tabIndex={-1}>Awaiting approval</h1>
            <p>Your registration is with the administration team.</p>
          </>
        ) : (
          <>
            <h1>Create your account</h1>
            <p>Submit your details for administrator approval.</p>
          </>
        )}
      </div>
      {awaitingApproval ? (
        <section className="workspace-card workspace-approval" aria-labelledby="approval-title">
          <h2 id="approval-title">Registration received</h2>
          <p className="workspace-approval-badge">Pending approval</p>
          <p className="workspace-approval-notice">You can sign in once an administrator approves your account.</p>
          <Link className="workspace-primary" to="/login">Return to sign in</Link>
        </section>
      ) : (
        <section className="workspace-card" aria-labelledby="registration-title">
          <h2 id="registration-title">Registration</h2>
          <form className="workspace-form" onSubmit={submit} aria-busy={submitting}>
            <label>First name<input name="firstName" autoComplete="given-name" maxLength={100} pattern={'.*\\S.*'} required /></label>
            <label>Last name<input name="lastName" autoComplete="family-name" maxLength={100} pattern={'.*\\S.*'} required /></label>
            <label>Email<input type="email" name="email" autoComplete="email" required /></label>
            <label>Phone (optional)<input type="tel" name="phone" autoComplete="tel" /></label>
            <label>
              Password
              <input type="password" name="password" autoComplete="new-password" minLength={8} pattern={passwordPattern} aria-describedby="registration-password-help" required />
            </label>
            <p id="registration-password-help" className="workspace-form-hint">
              Use at least 8 characters, including uppercase and lowercase letters, a number, and one of @ $ ! % * ? &amp;.
            </p>
            {message && <p className="workspace-error" role="alert">{message}</p>}
            <div className="workspace-form-actions">
              <button className="workspace-primary" type="submit" disabled={submitting}>
                {submitting ? 'Submitting…' : 'Submit registration'}
              </button>
              <Link to="/login">Sign in</Link>
            </div>
          </form>
        </section>
      )}
    </WorkspaceLayout>
  );
}
