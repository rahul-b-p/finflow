import { useEffect, useEffectEvent, useRef, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { adminClient, AdminRequestError } from '../../api/adminClient';
import type { components } from '../../api/generated/admin';
import { useEffectiveAccess } from '../../context/EffectiveAccessContext';
import { peopleNavItem } from '../../WorkspaceLayout';
import type { RegistrationFeedback } from './PeoplePage';
import { RegistrationIntro, RegistrationTime } from './RegistrationQueue';

type Registration = components['schemas']['Registration'];
type Decision = components['schemas']['Decision'];
const accountStatuses: Record<Registration['status'], string> = {
  PENDING_APPROVAL: 'Pending approval', ACTIVE: 'Active', REJECTED: 'Rejected', SUSPENDED: 'Suspended', DELETED: 'Deleted',
};
const registrationDecide = 'ADMIN:REGISTRATION_DECIDE';
const approvalApply = 'RBAC:ACCOUNT_APPROVAL_APPLY';
const unconfirmed = 'The decision could not be confirmed. Review the current queue before trying again.';

function decisionMessage(outcome: Decision) {
  return outcome === 'APPROVED' ? 'Registration approved.' : 'Registration rejected.';
}

function recoveryMessage(error: AdminRequestError) {
  if (error.kind === 'staleReference') return 'This registration reference expired. Select a fresh entry from the queue.';
  if (error.kind === 'notFound') return 'This registration is no longer available. The queue has been reopened.';
  if (error.kind === 'conflict') return 'This decision conflicts with the current registration state. Review the current queue.';
  return unconfirmed;
}

export function RegistrationReviewPage() {
  const { registrationRef } = useParams();
  // A different route target must never inherit a loaded detail or an in-flight decision.
  return registrationRef ? <RegistrationReview key={registrationRef} registrationRef={registrationRef} /> : null;
}

function RegistrationReview({ registrationRef }: { registrationRef: string }) {
  const navigate = useNavigate();
  const { allows, refresh } = useEffectiveAccess();
  const [detail, setDetail] = useState<Registration>();
  const [error, setError] = useState('');
  const [version, setVersion] = useState(0);
  const [saving, setSaving] = useState(false);
  const active = useRef(false);
  const writing = useRef(false);
  const feedback = useRef<HTMLParagraphElement>(null);

  const returnToQueue = (registrationFeedback: RegistrationFeedback) => {
    navigate(peopleNavItem.to, { replace: true, state: { registrationFeedback } });
  };
  const recoverDetail = useEffectEvent((message: string) => returnToQueue({ kind: 'error', message }));

  useEffect(() => {
    active.current = true;
    return () => { active.current = false; };
  }, []);
  useEffect(() => {
    if (error) feedback.current?.focus();
  }, [error]);
  useEffect(() => {
    let current = true;
    void adminClient.getRegistration(registrationRef).then((data) => {
      if (current) setDetail(data);
    }).catch((error: unknown) => {
      if (!current) return;
      if (error instanceof AdminRequestError && error.recovery === 'clear-and-reload') {
        recoverDetail(recoveryMessage(error));
      } else {
        setError(error instanceof AdminRequestError ? error.message : 'The registration could not be loaded.');
      }
    });
    return () => { current = false; };
  }, [registrationRef, version]);

  const pending = detail?.status === 'PENDING_APPROVAL' && !detail.decision;
  const canReject = pending && allows(registrationDecide);
  const canApprove = canReject && allows(approvalApply);

  async function decide(outcome: Decision) {
    if (writing.current || error || !(outcome === 'APPROVED' ? canApprove : canReject)) return;
    writing.current = true;
    setSaving(true);
    try {
      const result = await adminClient.decideRegistration(registrationRef, { outcome });
      if (!active.current) return;
      // Another reviewer may have committed a different decision first.
      const recorded = result.decision?.outcome;
      returnToQueue(recorded === 'APPROVED' || recorded === 'REJECTED'
        ? { kind: 'decision', message: decisionMessage(recorded) }
        : { kind: 'error', message: unconfirmed });
    } catch (error) {
      if (!active.current) return;
      if (error instanceof AdminRequestError && error.recovery === 'none') {
        setError(error.message);
        if (error.kind === 'forbidden') void refresh();
        setSaving(false);
      } else {
        // Drop the target; the next route reads the queue from scratch, never replaying a write.
        returnToQueue({ kind: 'error', message: error instanceof AdminRequestError ? recoveryMessage(error) : unconfirmed });
      }
    } finally {
      writing.current = false;
    }
  }

  return <>
    <RegistrationIntro title="Registration review" description="An approved account receives the default end-user privileges." />
    <section className="workspace-card registration-card" aria-labelledby="registration-detail-title">
      <h2 id="registration-detail-title">{detail?.applicantName ?? 'Registration details'}</h2>
      {!detail && !error && <p role="status">Loading registration…</p>}
      {detail && <>
        <p className={`registration-status${pending ? ' registration-status--pending' : ''}`}>{accountStatuses[detail.status]}</p>
        <p>Submitted <RegistrationTime value={detail.submittedAt} /></p>
        {detail.decision && <p>{decisionMessage(detail.decision.outcome)} <RegistrationTime value={detail.decision.decidedAt} /></p>}
        {pending && !canReject && <p>You have permission to view this registration, but not to decide it.</p>}
        {canReject && !error && <div className="workspace-form-actions">
          {canApprove && <button type="button" className="workspace-primary" disabled={saving}
            onClick={() => void decide('APPROVED')}>Approve registration</button>}
          <button type="button" className="workspace-secondary registration-reject" disabled={saving}
            onClick={() => void decide('REJECTED')}>Reject</button>
          {saving && <span role="status">Recording decision…</span>}
        </div>}
      </>}
      {error && <p ref={feedback} tabIndex={-1} role="alert" className="workspace-error">{error}</p>}
      <div className="workspace-form-actions">
        <Link to={peopleNavItem.to}>Back to People</Link>
        {error && <button type="button" className="workspace-secondary" onClick={() => {
          setDetail(undefined);
          setError('');
          setVersion((value) => value + 1);
        }}>Reload registration</button>}
      </div>
    </section>
  </>;
}
