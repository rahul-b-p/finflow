import { useEffect, useRef, useState, type FormEvent } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { rbacClient } from '../../api/rbacClient';
import { useEffectiveAccess } from '../../context/EffectiveAccessContext';
import { memberAccessPath } from '../../MemberHome';
import { AccessBadge, AccessReadFeedback, MemberAccessIntro, canRequestFeature, readFeatures, useMemberAccessRead } from './memberAccess';

const MAX_REASON_LENGTH = 1000;
const unconfirmed = 'We could not confirm that your request was submitted. Check the current status before trying again.';

export function PrivilegeRequestPage() {
  const { privilege } = useParams();
  const navigate = useNavigate();
  const { refresh, revalidateAfterResponse } = useEffectiveAccess();
  const features = useMemberAccessRead(readFeatures);
  const feature = features.state.kind === 'ready' ? features.state.data.find((item) => item.privilege === privilege) : undefined;
  const eligible = feature && canRequestFeature(feature);
  const [reason, setReason] = useState('');
  const [reasonError, setReasonError] = useState('');
  const [submissionError, setSubmissionError] = useState('');
  const [sending, setSending] = useState(false);
  const reasonInput = useRef<HTMLTextAreaElement>(null);
  const activeWrite = useRef<AbortController | undefined>(undefined);
  useEffect(() => () => activeWrite.current?.abort(), []);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!eligible || activeWrite.current) return;
    const trimmed = reason.trim();
    const error = !trimmed ? 'Enter a business reason.' : trimmed.length > MAX_REASON_LENGTH ? 'Use 1000 characters or fewer.' : '';
    setReasonError(error);
    if (error) {
      reasonInput.current?.focus();
      return;
    }
    const controller = new AbortController();
    activeWrite.current = controller;
    setSending(true);
    setSubmissionError('');
    try {
      const { data, response } = await rbacClient.POST('/me/requests', {
        body: { privilege: feature.privilege, reason: trimmed }, signal: controller.signal,
      });
      if (controller.signal.aborted) return;
      if (response.status === 201 && data?.status === 'REQUESTED' && data.feature?.privilege === feature.privilege) {
        // Route entry reloads effective access, features, and history from the API.
        navigate(memberAccessPath, { replace: true, state: { requestSubmitted: true } });
        return;
      }
      setSubmissionError(response.status === 409 ? 'Access status changed. Review the current status before trying again.' :
        response.status === 403 ? 'You are not allowed to submit this request.' :
          response.status === 400 ? 'The request was not accepted. Check the reason and current eligibility.' : unconfirmed);
      void revalidateAfterResponse(response);
    } catch {
      if (controller.signal.aborted) return;
      setSubmissionError(unconfirmed);
      void refresh();
    } finally {
      if (!controller.signal.aborted) {
        activeWrite.current = undefined;
        setSending(false);
      }
    }
    features.reload();
  }

  return <>
    <MemberAccessIntro title="Request a privilege" description="Explain why you need access to this feature." />
    <div className="workspace-grid">
      <section className="workspace-card rbac-card" aria-labelledby="request-feature-title">
        <h2 id="request-feature-title">{feature?.label ?? 'Feature request'}</h2>
        {submissionError && <p role="alert" className="workspace-error rbac-submission-feedback">{submissionError}</p>}
        {features.state.kind !== 'ready' ? <AccessReadFeedback kind={features.state.kind} label="Feature access" /> :
          !feature ? <p role="status">This feature is unavailable for requests.</p> : !eligible ? (
            <div className="rbac-submission-feedback" role="status"><AccessBadge status={feature.accessStatus} />
              <p>This feature can’t be requested right now.</p>
            </div>
          ) : <>
            {feature.accessStatus === 'REJECTED' && <p className="rbac-submission-feedback">Your previous request was rejected. You can submit a new reason.</p>}
            <form className="workspace-form" noValidate onSubmit={submit}>
              <div>
                <label htmlFor="business-reason">Business reason</label>
                <textarea ref={reasonInput} id="business-reason" rows={3} required value={reason} readOnly={sending}
                  aria-invalid={Boolean(reasonError)} aria-describedby={reasonError ? 'business-reason-hint business-reason-error' : 'business-reason-hint'}
                  onChange={(event) => { setReason(event.target.value); setReasonError(''); }} />
                <p id="business-reason-hint">Required · Up to 1000 characters.</p>
                {reasonError && <p id="business-reason-error" className="workspace-error" role="alert">{reasonError}</p>}
              </div>
              <div className="workspace-form-actions">
                <button className="workspace-primary" type="submit" disabled={sending}>{sending ? 'Sending…' : 'Send request'}</button>
                {sending && <span role="status">Submitting request…</span>}
              </div>
            </form>
          </>}
        <div className="workspace-form-actions rbac-request-footer">
          <Link to={memberAccessPath}>Back to Feature access</Link>
          {features.state.kind !== 'ready' && features.state.kind !== 'loading' && <button type="button" className="workspace-secondary"
            onClick={() => { void refresh(); features.reload(); }}>Refresh access</button>}
        </div>
      </section>
      <aside className="workspace-card rbac-card" aria-labelledby="approval-process-title">
        <p className="workspace-eyebrow">Details</p>
        <h2 id="approval-process-title">Approval process</h2>
        <p>An administrator reviews your request. Approval grants access to this feature.</p>
      </aside>
    </div>
  </>;
}
