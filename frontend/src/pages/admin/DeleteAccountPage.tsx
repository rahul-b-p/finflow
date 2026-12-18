import { useEffect, useEffectEvent, useRef, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { adminClient, AdminRequestError } from '../../api/adminClient';
import type { components } from '../../api/generated/admin';
import { useEffectiveAccess } from '../../context/EffectiveAccessContext';
import { peopleNavItem } from '../../WorkspaceLayout';
import type { RegistrationFeedback } from './PeoplePage';
import { RegistrationIntro } from './RegistrationQueue';

type AccountDetail = components['schemas']['AccountDetail'];
const accountDelete = 'ADMIN:ACCOUNT_DELETE';

function deletionRecoveryMessage(error: AdminRequestError) {
  if (error.kind === 'staleReference') return 'This account reference expired. Select the account from People again.';
  if (error.kind === 'notFound') return 'This account is no longer available.';
  return 'The deletion could not be confirmed.';
}

export function DeleteAccountPage() {
  const { accountRef } = useParams();
  return accountRef ? <DeleteAccount key={accountRef} accountRef={accountRef} /> : null;
}

function DeleteAccount({ accountRef }: { accountRef: string }) {
  const navigate = useNavigate();
  const { allows, refresh } = useEffectiveAccess();
  const [detail, setDetail] = useState<AccountDetail>();
  const [error, setError] = useState('');
  const [version, setVersion] = useState(0);
  const [saving, setSaving] = useState(false);
  const active = useRef(false);
  const writing = useRef(false);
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
        recoverDetail(deletionRecoveryMessage(err));
      } else {
        setError(err instanceof AdminRequestError ? err.message : 'The account could not be loaded.');
      }
    });
    return () => { current = false; };
  }, [accountRef, version]);

  const canDelete = Boolean(detail?.actions.includes('DELETE') && allows(accountDelete));

  async function confirmDeletion() {
    if (!detail || !canDelete || writing.current) return;
    writing.current = true;
    setSaving(true);
    setError('');
    try {
      await adminClient.confirmManagedAccountDeletion(accountRef, {
        expectedRevision: detail.revision,
        confirmed: true,
      });
      if (!active.current) return;
      returnToPeople({ kind: 'decision', message: `${detail.displayName} deleted.` });
    } catch (err) {
      if (!active.current) return;
      if (err instanceof AdminRequestError && err.recovery === 'clear-and-reload') {
        if (err.kind === 'staleReference' || err.kind === 'notFound') {
          returnToPeople({ kind: 'error', message: deletionRecoveryMessage(err) });
          return;
        }
        setError(err.kind === 'conflict'
          ? 'The account changed since it was reviewed. Review the updated details before confirming deletion.'
          : 'Deletion could not be confirmed. Review the refreshed account before trying again.');
        try {
          const refreshed = await adminClient.getManagedAccount(accountRef);
          if (active.current) setDetail(refreshed);
        } catch (reloadErr) {
          if (!active.current) return;
          if (reloadErr instanceof AdminRequestError && reloadErr.recovery === 'clear-and-reload') {
            returnToPeople({ kind: 'error', message: deletionRecoveryMessage(reloadErr) });
          }
        }
      } else {
        setError(err instanceof AdminRequestError ? err.message : 'The account could not be deleted.');
        if (err instanceof AdminRequestError && err.kind === 'forbidden') void refresh();
      }
    } finally {
      writing.current = false;
      if (active.current) setSaving(false);
    }
  }

  const detailsUrl = `${peopleNavItem.to}/${encodeURIComponent(accountRef)}`;

  return <>
    <RegistrationIntro title="Delete account" description="Review the member before confirming deletion." />
    <section className="workspace-card registration-card" aria-labelledby="delete-account-title">
      <h2 id="delete-account-title">{detail?.displayName ?? 'Account deletion'}</h2>
      {!detail && !error && <p role="status">Loading account details…</p>}
      {detail && <>
        <p className="workspace-approval-notice">
          Deleting this account permanently removes its access to the workspace and blocks sign-in while preserving audit history.
        </p>
        {!canDelete && !error && <p role="alert" className="workspace-error">
          This account cannot be deleted with its current status or your privileges.
        </p>}
        <div className="workspace-form-actions">
          {canDelete && <button type="button" className="workspace-secondary registration-reject" disabled={saving}
            onClick={() => void confirmDeletion()}>Confirm deletion</button>}
          <Link className="workspace-secondary" to={detailsUrl} state={{ restoreFocus: 'delete' }}>Keep account</Link>
          {saving && <span role="status">Deleting account…</span>}
        </div>
      </>}
      {error && <p ref={errorRef} tabIndex={-1} role="alert" className="workspace-error">{error}</p>}
      {!detail && error && <div className="workspace-form-actions">
        <Link to={detailsUrl} state={{ restoreFocus: 'delete' }}>Keep account</Link>
        <button type="button" className="workspace-secondary" onClick={() => {
          setError('');
          setVersion((v) => v + 1);
        }}>Reload account</button>
      </div>}
    </section>
  </>;
}
