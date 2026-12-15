import { useCallback, useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import type { components } from '../../api/generated/rbac';
import { rbacClient } from '../../api/rbacClient';
import { useEffectiveAccess } from '../../context/EffectiveAccessContext';
import { accessControlNavItem } from '../../WorkspaceLayout';
import { AdminAccessIntro } from './AccessControlPage';
import { AccessReadFeedback } from './memberAccess';

type RoleTarget = components['schemas']['RoleTarget'];
type RoleTargetPage = components['schemas']['RoleTargetPage'];
type RoleName = components['schemas']['RoleName'];
const PAGE_SIZE = 25;
const unconfirmed = 'We could not confirm the role change. Refresh the account list to check its current role before trying again.';

export function AssignRolePage() {
  const { revalidateAfterResponse } = useEffectiveAccess();
  const [page, setPage] = useState(0);
  const [targets, setTargets] = useState<RoleTargetPage>();
  const [selected, setSelected] = useState<RoleTarget>();
  const [destinationRole, setDestinationRole] = useState<RoleName>('END_USER');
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
    void rbacClient.GET('/role-targets', { params: { query: { page, size: PAGE_SIZE } }, signal: controller.signal })
      .then(({ data, response }) => {
        if (controller.signal.aborted) return;
        if (response.ok && data) {
          setTargets(data);
          setSelected((prev) => {
            if (!prev) return undefined;
            const refreshed = data.items.find((item) => item.accountRef === prev.accountRef);
            if (refreshed) {
              setDestinationRole(refreshed.role);
            }
            return refreshed;
          });
        } else {
          setReadError(response.status === 403
            ? 'Access denied. You don’t have permission to assign roles.'
            : 'Role targets are unavailable. Try refreshing.');
          void revalidateAfterResponse(response);
        }
      })
      .catch(() => {
        if (!controller.signal.aborted) setReadError('Role targets are unavailable. Try refreshing.');
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [page, revalidateAfterResponse, version]);

  const reloadTargets = useCallback(() => {
    setVersion((value) => value + 1);
  }, []);

  function selectTarget(target: RoleTarget) {
    setSelected(target);
    setDestinationRole(target.role);
    setSaveError('');
    setSaveNotice('');
  }

  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selected || saving || activeWrite.current) return;
    const controller = new AbortController();
    activeWrite.current = controller;
    setSaving(true);
    setSaveError('');
    setSaveNotice('');

    try {
      const { data, error, response } = await rbacClient.PUT('/role-targets/{accountRef}/role', {
        params: { path: { accountRef: selected.accountRef } },
        body: { expectedRole: selected.role, role: destinationRole },
        signal: controller.signal,
      });
      if (controller.signal.aborted) return;
      if (response.ok && data) {
        setSaveNotice(`Updated role for ${selected.accountLabel} to ${data.role}.`);
        reloadTargets();
        return;
      }
      if (response.status === 449) {
        setSelected(undefined);
        setSaveError('The selected account reference expired. Select the account again from the refreshed list.');
        reloadTargets();
      } else if (response.status === 409) {
        const errorCode = error?.errorCode;
        if (errorCode === 'LAST_ACTIVE_SUPER_ADMIN') {
          setSaveError('Cannot remove the last active Super Admin. Keep at least one active Super Admin before reassigning this account.');
        } else {
          setSaveError('This account’s role changed while you were editing. Review the refreshed role before saving again.');
          reloadTargets();
        }
      } else if (response.status === 404) {
        setSelected(undefined);
        setSaveError('This account is no longer available for role assignment.');
        reloadTargets();
      } else if (response.status === 403) {
        setSaveError('You do not have permission to assign this role.');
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

  return <>
    <AdminAccessIntro
      title="Assign role"
      description={selected ? `Update the role for ${selected.accountLabel}.` : 'Choose an active account and assign its built-in role.'}
    />
    <div className="workspace-grid">
      <section className="workspace-card rbac-card" aria-labelledby="role-targets-title">
        <div className="rbac-card-heading">
          <h2 id="role-targets-title">Eligible accounts</h2>
          <button type="button" className="workspace-secondary" onClick={reloadTargets} disabled={loading}>
            Refresh accounts
          </button>
        </div>
        <p className="rbac-policy-note">
          Role changes take effect on the account’s next action. Leaving END_USER removes member-specific grants; returning to END_USER applies the current default baseline.
        </p>
        {loading && !targets && <AccessReadFeedback kind="loading" label="Role targets" />}
        {readError && <p role="alert" className="workspace-error rbac-submission-feedback">{readError}</p>}
        {targets && !readError && (targets.items.length > 0 ? (
          <ul className="rbac-list">
            {targets.items.map((target) => {
              const isSelected = selected?.accountRef === target.accountRef;
              return (
                <li key={target.accountRef} className={`rbac-row${isSelected ? ' rbac-target-selected' : ''}`}>
                  <span className="rbac-feature-icon" aria-hidden="true">◎</span>
                  <div className="rbac-feature">
                    <strong>{target.accountLabel}</strong>
                    <small>Current role: {target.role}</small>
                  </div>
                  <button
                    type="button"
                    className="workspace-secondary rbac-action"
                    aria-pressed={isSelected}
                    onClick={() => selectTarget(target)}
                  >
                    {isSelected ? `Selected ${target.accountLabel}` : `Select ${target.accountLabel}`}
                  </button>
                </li>
              );
            })}
          </ul>
        ) : (
          <p role="status">{page === 0 ? 'No eligible accounts are available for role assignment.' : 'No eligible accounts on this page.'}</p>
        ))}
        {targets && !readError && (page > 0 || targets.hasMore) && (
          <div className="workspace-form-actions rbac-pagination">
            <button type="button" className="workspace-secondary" disabled={page === 0} onClick={() => setPage((p) => p - 1)}>
              Previous page
            </button>
            <span>Page {page + 1}</span>
            <button type="button" className="workspace-secondary" disabled={!targets.hasMore} onClick={() => setPage((p) => p + 1)}>
              Next page
            </button>
          </div>
        )}
      </section>
      <section className="workspace-card rbac-card" aria-labelledby="role-assignment-title">
        <h2 id="role-assignment-title">Role assignment</h2>
        {saveError && <p ref={errorAlert} tabIndex={-1} role="alert" className="workspace-error rbac-submission-feedback">{saveError}</p>}
        {saveNotice && <p className="rbac-notice rbac-submission-feedback" role="status">{saveNotice}</p>}
        {!selected ? (
          <p role="status">Select an account from the list to assign its built-in role.</p>
        ) : (
          <form className="workspace-form" onSubmit={(event) => void submit(event)}>
            <p className="rbac-feature">Target: <strong>{selected.accountLabel}</strong></p>
            <label htmlFor="assign-role-select">
              Role
              <select
                id="assign-role-select"
                value={destinationRole}
                disabled={saving}
                onChange={(event) => setDestinationRole(event.target.value as RoleName)}
              >
                {selected.allowedRoles.map((role) => (
                  <option key={role} value={role}>{role}</option>
                ))}
              </select>
            </label>
            <div className="workspace-form-actions">
              <button type="submit" className="workspace-primary" disabled={saving}>
                {saving ? 'Saving…' : 'Save role'}
              </button>
              {saving && <span role="status">Saving role assignment…</span>}
            </div>
          </form>
        )}
        <div className="workspace-form-actions rbac-request-footer">
          <Link to={accessControlNavItem.to}>Back to Access control</Link>
        </div>
      </section>
    </div>
  </>;
}
