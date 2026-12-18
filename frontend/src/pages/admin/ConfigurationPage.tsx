import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import { AdminRequestError, adminClient } from '../../api/adminClient';
import type { components } from '../../api/generated/admin';
import { useEffectiveAccess } from '../../context/EffectiveAccessContext';

type AuthenticationPolicy = components['schemas']['AuthenticationPolicy'];
type TwoFactorMode = components['schemas']['TwoFactorMode'];

export function ConfigurationPage() {
  const { allows } = useEffectiveAccess();
  const canWrite = allows('ADMIN:CONFIG_WRITE');

  const [policy, setPolicy] = useState<AuthenticationPolicy | null>(null);
  const [lifetimeDraft, setLifetimeDraft] = useState('');
  const [modeDraft, setModeDraft] = useState<TwoFactorMode>('OPTIONAL');
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const heading = useRef<HTMLHeadingElement>(null);

  useEffect(() => {
    heading.current?.focus();
  }, []);

  const loadPolicy = useCallback(async (preserveAlert = false) => {
    setLoading(true);
    if (!preserveAlert) setError(null);
    try {
      const data = await adminClient.getAuthenticationPolicy();
      setPolicy(data);
      setLifetimeDraft(data.sessionLifetimeMinutes != null ? String(data.sessionLifetimeMinutes) : '');
      setModeDraft(data.twoFactorMode);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load system configuration.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadPolicy();
  }, [loadPolicy]);

  async function onSubmit(event: FormEvent) {
    event.preventDefault();
    if (!policy || !canWrite || saving) return;
    setStatusMessage(null);

    const parsed = Number(lifetimeDraft.trim());
    if (!lifetimeDraft.trim() || !Number.isInteger(parsed) || parsed < 1 || parsed > 1440) {
      setError('Session TTL must be a whole number between 1 and 1,440 minutes.');
      return;
    }

    setError(null);
    setSaving(true);
    try {
      const saved = await adminClient.saveAuthenticationPolicy({
        expectedRevision: policy.revision,
        sessionLifetimeMinutes: parsed,
        twoFactorMode: modeDraft,
      });
      setPolicy(saved);
      setLifetimeDraft(saved.sessionLifetimeMinutes != null ? String(saved.sessionLifetimeMinutes) : String(parsed));
      setModeDraft(saved.twoFactorMode);
      setStatusMessage('Authentication configuration saved.');
    } catch (err) {
      if (err instanceof AdminRequestError && err.status === 409) {
        setError('Configuration was updated elsewhere. Reloaded the latest revision — review and save again.');
        await loadPolicy(true);
      } else {
        setError(err instanceof Error ? err.message : 'Unable to save configuration.');
      }
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="workspace-stack">
      <header className="workspace-page-header">
        <p className="workspace-eyebrow">ADMINISTRATION</p>
        <h1 ref={heading} tabIndex={-1} className="workspace-heading">System configuration</h1>
        <p className="workspace-subtitle">Manage session and authentication policies.</p>
      </header>

      <section className="workspace-card" aria-labelledby="auth-policy-heading">
        <h2 id="auth-policy-heading">Authentication policy</h2>

        {loading && !policy ? (
          <p role="status">Loading configuration…</p>
        ) : (
          <>
            {policy && (
              <p className="workspace-callout" role="note">
                {policy.source === 'DEPLOYED_DEFAULT'
                  ? 'Currently using deployed defaults (no configuration saved yet). Saving creates the first audited revision.'
                  : `Using saved policy revision ${policy.revision}.`}
              </p>
            )}

            {!canWrite && (
              <p className="workspace-hint">
                Read-only view: updating authentication policy requires configuration write permission.
              </p>
            )}

            <form className="workspace-form" noValidate onSubmit={onSubmit} aria-busy={saving}>
              <label className="workspace-field">
                <span>Session TTL in minutes</span>
                <input
                  type="number"
                  min={1}
                  max={1440}
                  step={1}
                  disabled={!canWrite || saving}
                  value={lifetimeDraft}
                  onChange={(e) => setLifetimeDraft(e.target.value)}
                />
              </label>

              <label className="workspace-field">
                <span>Two-factor authentication</span>
                <select
                  disabled={!canWrite || saving}
                  value={modeDraft}
                  onChange={(e) => setModeDraft(e.target.value as TwoFactorMode)}
                >
                  <option value="REQUIRED">Required</option>
                  <option value="OPTIONAL">Optional</option>
                </select>
              </label>

              <ul className="workspace-hint">
                <li>Configured session TTL sets a fixed maximum lifetime for newly issued sessions; existing verified sessions keep their original lifetime.</li>
                <li>Moving to Required immediately ends unverified sessions and requires unenrolled accounts to enroll an authenticator on next sign-in.</li>
                <li>Enrolled accounts continue verifying two-factor codes even when policy is Optional.</li>
              </ul>

              {error && <p role="alert" className="workspace-error">{error}</p>}
              {statusMessage && <p role="status" className="workspace-success">{statusMessage}</p>}

              <div className="workspace-form-actions">
                <button
                  type="submit"
                  className="workspace-primary"
                  disabled={!canWrite || saving || !policy}
                >
                  {saving ? 'Saving…' : 'Save configuration'}
                </button>
              </div>
            </form>
          </>
        )}
      </section>
    </div>
  );
}
