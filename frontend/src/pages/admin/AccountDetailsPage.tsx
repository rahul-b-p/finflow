import { useEffect, useEffectEvent, useRef, useState } from 'react';
import { Link, useLocation, useNavigate, useParams } from 'react-router-dom';
import { adminClient, AdminRequestError } from '../../api/adminClient';
import type { components } from '../../api/generated/admin';
import { useEffectiveAccess, RBAC } from '../../context/EffectiveAccessContext';
import { accessControlNavItem, peopleNavItem } from '../../WorkspaceLayout';
import { accountStatusLabels, type RegistrationFeedback } from './PeoplePage';
import { RegistrationIntro } from './RegistrationQueue';

type AccountDetail = components['schemas']['AccountDetail'];
type LifecycleKind = 'suspend' | 'reinstate';

const accountSuspend = 'ADMIN:ACCOUNT_SUSPEND';
const accountReinstate = 'ADMIN:ACCOUNT_REINSTATE';
const accountDelete = 'ADMIN:ACCOUNT_DELETE';

function detailRecoveryMessage(error: AdminRequestError) {
  if (error.kind === 'staleReference') return 'This account reference expired. Select the account from People again.';
  if (error.kind === 'notFound') return 'This account is no longer available.';
  return 'The account could not be loaded.';
}

export function AccountDetailsPage() {
  const { accountRef } = useParams();
  return accountRef ? <AccountDetails key={accountRef} accountRef={accountRef} /> : null;
}

function AccountDetails({ accountRef }: { accountRef: string }) {
  const navigate = useNavigate();
  const location = useLocation();
  const restoreDeleteFocus = location.state?.restoreFocus === 'delete';
  const { allows, refresh } = useEffectiveAccess();
  const [detail, setDetail] = useState<AccountDetail>();
  const [statusMessage, setStatusMessage] = useState('');
  const [error, setError] = useState('');
  const [version, setVersion] = useState(0);
  const [saving, setSaving] = useState(false);
  const active = useRef(false);
  const writing = useRef(false);
  const deleteLinkRef = useRef<HTMLAnchorElement>(null);
  const restoredFocus = useRef(false);
  const errorRef = useRef<HTMLParagraphElement>(null);

  const returnToPeople = (peopleFeedback: RegistrationFeedback) => {
    navigate(peopleNavItem.to, { replace: true, state: { peopleFeedback } });
  };
  const recoverDetail = useEffectEvent((message: string) => returnToPeople({ kind: 'error', message }));

  useEffect(() => {
    active.current = true;
    return () => { active.current = false; };
  }, []);

  useEffect(() => {
    if (error) errorRef.current?.focus();
  }, [error]);

  useEffect(() => {
    let current = true;
    void adminClient.getManagedAccount(accountRef).then((data) => {
      if (current) setDetail(data);
    }).catch((err: unknown) => {
      if (!current) return;
      if (err instanceof AdminRequestError && err.recovery === 'clear-and-reload') {
        recoverDetail(detailRecoveryMessage(err));
      } else {
        setError(err instanceof AdminRequestError ? err.message : 'The account details could not be loaded.');
      }
    });
    return () => { current = false; };
  }, [accountRef, version]);

  const canSuspend = Boolean(detail?.actions.includes('SUSPEND') && allows(accountSuspend));
  const canReinstate = Boolean(detail?.actions.includes('REINSTATE') && allows(accountReinstate));
  const canEditRole = Boolean(detail?.actions.includes('EDIT_ROLE') && detail.roleTargetRef && allows(RBAC.roleWrite));
  const canDelete = Boolean(detail?.actions.includes('DELETE') && allows(accountDelete));

  useEffect(() => {
    if (restoreDeleteFocus && !restoredFocus.current && detail && canDelete && deleteLinkRef.current) {
      restoredFocus.current = true;
      deleteLinkRef.current.focus();
    }
  }, [restoreDeleteFocus, detail, canDelete]);

  async function applyLifecycle(kind: LifecycleKind) {
    if (!detail || writing.current) return;
    if (kind === 'suspend' && !canSuspend) return;
    if (kind === 'reinstate' && !canReinstate) return;
    writing.current = true;
    setSaving(true);
    setError('');
    setStatusMessage('');
    try {
      const body = { expectedRevision: detail.revision };
      const updated = kind === 'suspend'
        ? await adminClient.suspendManagedAccount(accountRef, body)
        : await adminClient.reinstateManagedAccount(accountRef, body);
      if (!active.current) return;
      setDetail(updated);
      setStatusMessage(kind === 'suspend' ? 'Account suspended.' : 'Account reinstated.');
    } catch (err) {
      if (!active.current) return;
      if (err instanceof AdminRequestError && err.recovery === 'clear-and-reload') {
        if (err.kind === 'staleReference' || err.kind === 'notFound') {
          returnToPeople({ kind: 'error', message: detailRecoveryMessage(err) });
          return;
        }
        setError(err.kind === 'conflict'
          ? 'The account changed before your update. Review the refreshed details before trying again.'
          : 'The update could not be confirmed. Review the refreshed details before trying again.');
        try {
          const refreshed = await adminClient.getManagedAccount(accountRef);
          if (active.current) setDetail(refreshed);
        } catch (reloadErr) {
          if (!active.current) return;
          if (reloadErr instanceof AdminRequestError && reloadErr.recovery === 'clear-and-reload') {
            returnToPeople({ kind: 'error', message: detailRecoveryMessage(reloadErr) });
          }
        }
      } else {
        setError(err instanceof AdminRequestError ? err.message : 'The account update could not be completed.');
        if (err instanceof AdminRequestError && err.kind === 'forbidden') void refresh();
      }
    } finally {
      writing.current = false;
      if (active.current) setSaving(false);
    }
  }

  return <>
    <RegistrationIntro
      title="Account details"
      description="Manage the status and role of this member."
      focusOnMount={!restoreDeleteFocus}
    />
    <section className="workspace-card registration-card" aria-labelledby="account-detail-title">
      <h2 id="account-detail-title">{detail?.displayName ?? 'Account summary'}</h2>
      {!detail && !error && <p role="status">Loading account details…</p>}
      {detail && <>
        <p className={`registration-status${detail.status === 'ACTIVE' ? ' registration-status--active' : detail.status === 'SUSPENDED' ? ' registration-status--pending' : ''}`}>
          {accountStatusLabels[detail.status]}
        </p>
        <p>Assigned role · {detail.role}</p>
        {statusMessage && <p role="status" className="registration-feedback registration-feedback--decision">{statusMessage}</p>}
        {(canSuspend || canReinstate || canEditRole || canDelete) && <div className="workspace-form-actions">
          {canSuspend && <button type="button" className="workspace-secondary" disabled={saving}
            onClick={() => void applyLifecycle('suspend')}>Suspend account</button>}
          {canReinstate && <button type="button" className="workspace-secondary" disabled={saving}
            onClick={() => void applyLifecycle('reinstate')}>Reinstate account</button>}
          {canEditRole && detail?.roleTargetRef && <Link className="workspace-secondary"
            to={`${accessControlNavItem.to}/assign-role`}
            state={{
              preselectedTarget: {
                accountRef: detail.roleTargetRef,
                accountLabel: detail.displayName,
                role: detail.role,
                returnAccountRef: accountRef,
              },
            }}>Edit role</Link>}
          {canDelete && <Link ref={deleteLinkRef} className="workspace-secondary registration-reject"
            to={`${peopleNavItem.to}/${encodeURIComponent(accountRef)}/delete`}>Delete account</Link>}
          {saving && <span role="status">Updating account…</span>}
        </div>}
      </>}
      {error && <p ref={errorRef} tabIndex={-1} role="alert" className="workspace-error">{error}</p>}
      <div className="workspace-form-actions">
        <Link to={peopleNavItem.to}>Back to People</Link>
        {error && !detail && <button type="button" className="workspace-secondary" onClick={() => {
          setError('');
          setVersion((v) => v + 1);
        }}>Reload account</button>}
      </div>
    </section>
  </>;
}
