import { useCallback, useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import type { components } from '../../api/generated/rbac';
import { rbacClient } from '../../api/rbacClient';
import { RBAC, useEffectiveAccess } from '../../context/EffectiveAccessContext';
import { accessControlNavItem } from '../../WorkspaceLayout';
import { AdminAccessIntro } from './AccessControlPage';
import { AccessReadFeedback } from './memberAccess';

type DefaultPolicy = components['schemas']['DefaultPolicy'];
type PrivilegeCode = components['schemas']['PrivilegeCode'];
const unconfirmed = 'We could not confirm that default privileges were saved. Refresh the policy before trying again.';

export function DefaultPrivilegesPage() {
  const { revalidateAfterResponse } = useEffectiveAccess();
  const [policy, setPolicy] = useState<DefaultPolicy>();
  const [selected, setSelected] = useState<Set<PrivilegeCode>>(() => new Set());
  const [readError, setReadError] = useState('');
  const [saveError, setSaveError] = useState('');
  const [saveNotice, setSaveNotice] = useState('');
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [version, setVersion] = useState(0);
  const activeWrite = useRef<AbortController | undefined>(undefined);
  const errorAlert = useRef<HTMLParagraphElement>(null);

  useEffect(() => () => activeWrite.current?.abort(), []);
  useEffect(() => {
    if (saveError) errorAlert.current?.focus();
  }, [saveError]);

  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    setReadError('');
    void rbacClient.GET('/defaults', { signal: controller.signal })
      .then(({ data, response }) => {
        if (controller.signal.aborted) return;
        if (response.ok && data) {
          setPolicy(data);
          setSelected(new Set([...data.requiredPrivileges, ...data.selected]));
        } else {
          setReadError(response.status === 403
            ? 'Access denied. You don’t have permission to manage default privileges.'
            : 'Default privileges are unavailable. Try refreshing.');
          void revalidateAfterResponse(response);
        }
      })
      .catch(() => {
        if (!controller.signal.aborted) setReadError('Default privileges are unavailable. Try refreshing.');
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [revalidateAfterResponse, version]);

  const reload = useCallback(() => {
    setVersion((value) => value + 1);
  }, []);

  function togglePrivilege(code: PrivilegeCode) {
    if (!policy || policy.requiredPrivileges.includes(code)) return;
    setSaveError('');
    setSaveNotice('');
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(code)) next.delete(code);
      else next.add(code);
      return next;
    });
  }

  async function save(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!policy || saving || activeWrite.current) return;
    const controller = new AbortController();
    activeWrite.current = controller;
    setSaving(true);
    setSaveError('');
    setSaveNotice('');

    const requiredSet = new Set(policy.requiredPrivileges);
    const orderedPrivileges = policy.eligible
      .map((item) => item.privilege)
      .filter((code) => requiredSet.has(code) || selected.has(code));

    try {
      const { data, response } = await rbacClient.PUT('/defaults', {
        body: { expectedRevision: policy.revision, privileges: orderedPrivileges },
        signal: controller.signal,
      });
      if (controller.signal.aborted) return;
      if (response.ok && data) {
        setPolicy(data);
        setSelected(new Set([...data.requiredPrivileges, ...data.selected]));
        setSaveNotice(`Saved default privileges (revision ${data.revision}). Future onboarding will receive this baseline.`);
        return;
      }
      if (response.status === 409) {
        setSaveError('Default privileges changed while you were editing. Review the refreshed policy before saving again.');
        reload();
      } else if (response.status === 403) {
        setSaveError('You do not have permission to update default privileges.');
      } else if (response.status === 400) {
        setSaveError('One or more selected privileges are no longer eligible. Refresh and review your selection.');
      } else {
        setSaveError(unconfirmed);
      }
      void revalidateAfterResponse(response);
    } catch {
      if (controller.signal.aborted) return;
      setSaveError(unconfirmed);
    } finally {
      if (!controller.signal.aborted) {
        activeWrite.current = undefined;
        setSaving(false);
      }
    }
  }

  const required = new Set(policy?.requiredPrivileges ?? []);

  return <>
    <AdminAccessIntro
      title="Default privileges"
      description="Set the grants assigned when a new end user is approved."
    />
    <section className="workspace-card rbac-card" aria-labelledby="default-privileges-title">
      <div className="rbac-card-heading">
        <h2 id="default-privileges-title">{RBAC.defaultsWrite ? 'END_USER' : 'Defaults'}</h2>
        {policy && <span className="rbac-badge">Policy revision {policy.revision}</span>}
      </div>
      <p className="rbac-policy-note">
        Changes apply to future account approvals and future END_USER role assignments. Existing member grants are not rewritten.
      </p>
      {loading && !policy && <AccessReadFeedback kind="loading" label="Default privileges" />}
      {readError && <p role="alert" className="workspace-error rbac-submission-feedback">{readError}</p>}
      {saveError && <p ref={errorAlert} tabIndex={-1} role="alert" className="workspace-error rbac-submission-feedback">{saveError}</p>}
      {saveNotice && <p className="rbac-notice rbac-submission-feedback" role="status">{saveNotice}</p>}
      {policy && !readError && (
        <form className="workspace-form" onSubmit={(event) => void save(event)}>
          <fieldset className="rbac-checkbox-group">
            <legend>Eligible end-user defaults</legend>
            {policy.eligible.map((item) => {
              const isRequired = required.has(item.privilege);
              const isChecked = isRequired || selected.has(item.privilege);
              return (
                <label key={item.privilege} className="rbac-checkbox-row">
                  <input
                    type="checkbox"
                    checked={isChecked}
                    disabled={isRequired || saving}
                    onChange={() => togglePrivilege(item.privilege)}
                  />
                  <span className="rbac-feature">
                    <strong>{item.privilege}</strong>
                    <small>{item.label}{isRequired ? ' · Required minimum default' : ''}</small>
                  </span>
                </label>
              );
            })}
          </fieldset>
          <div className="workspace-form-actions">
            <button type="submit" className="workspace-primary" disabled={saving}>
              {saving ? 'Saving…' : 'Save default grants'}
            </button>
            {saving && <span role="status">Saving default privileges…</span>}
          </div>
        </form>
      )}
      <div className="workspace-form-actions rbac-request-footer">
        <Link to={accessControlNavItem.to}>Back to Access control</Link>
        {readError && (
          <button type="button" className="workspace-secondary" onClick={reload}>
            Refresh defaults
          </button>
        )}
      </div>
    </section>
  </>;
}
