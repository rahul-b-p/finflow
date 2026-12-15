import { useCallback, useEffect, useRef, useState } from 'react';
import { Link, useLocation, useNavigate, useParams } from 'react-router-dom';
import type { components } from '../../api/generated/rbac';
import { rbacClient } from '../../api/rbacClient';
import { RBAC, useEffectiveAccess } from '../../context/EffectiveAccessContext';
import { accessControlNavItem } from '../../WorkspaceLayout';
import { AdminAccessIntro, reviewQueuePage, reviewQueueSearch, type ReviewQueueFeedback } from './AccessControlPage';
import { AccessBadge } from './memberAccess';

type ReviewDetail = components['schemas']['ReviewDetail'];
type Decision = components['schemas']['DecisionAction'];
const unconfirmed = 'We could not confirm the decision. Refresh the request to check its current status before trying again.';

export function AccessReviewPage() {
  const { requestRef } = useParams();
  const { search } = useLocation();
  const navigate = useNavigate();
  const { allows, revalidateAfterResponse } = useEffectiveAccess();
  const backToQueue = accessControlNavItem.to + reviewQueueSearch(reviewQueuePage(search));
  const returnToQueue = useCallback((state: ReviewQueueFeedback) => {
    navigate(backToQueue, { replace: true, state });
  }, [backToQueue, navigate]);
  const [detail, setDetail] = useState<ReviewDetail>();
  const [readError, setReadError] = useState('');
  const [decisionError, setDecisionError] = useState('');
  const [needsRead, setNeedsRead] = useState(false);
  const [version, setVersion] = useState(0);
  const [saving, setSaving] = useState(false);
  const activeWrite = useRef<AbortController | undefined>(undefined);
  const feedback = useRef<HTMLParagraphElement>(null);
  useEffect(() => () => activeWrite.current?.abort(), []);
  useEffect(() => {
    if (decisionError) feedback.current?.focus();
  }, [decisionError]);

  useEffect(() => {
    if (!requestRef) return;
    const controller = new AbortController();
    void rbacClient.GET('/requests/{requestRef}', { params: { path: { requestRef } }, signal: controller.signal })
      .then(({ data, response }) => {
        if (controller.signal.aborted) return;
        if (response.status === 449) {
          // The queue owns the reference. Never retry a stale detail or substitute another target.
          returnToQueue({ kind: 'expired' });
        } else if (response.ok && data) {
          setDetail(data);
        } else {
          setReadError(response.status === 403 || response.status === 404
            ? 'This request is no longer available to review.' : 'Privilege request details are unavailable. Try refreshing.');
          void revalidateAfterResponse(response);
        }
      }).catch(() => {
        if (!controller.signal.aborted) setReadError('Privilege request details are unavailable. Try refreshing.');
      });
    return () => controller.abort();
  }, [requestRef, returnToQueue, revalidateAfterResponse, version]);

  function reloadDetail() {
    setDetail(undefined);
    setReadError('');
    setNeedsRead(false);
    setVersion((value) => value + 1);
  }

  async function decide(decision: Decision) {
    if (!requestRef || !allows(RBAC.requestReview) || detail?.status !== 'REQUESTED' ||
        !detail.allowedDecisions.includes(decision) || needsRead || activeWrite.current) return;
    const controller = new AbortController();
    activeWrite.current = controller;
    setSaving(true);
    setDecisionError('');
    try {
      const { data, response } = await rbacClient.PUT('/requests/{requestRef}/decision', {
        params: { path: { requestRef } }, body: { decision }, signal: controller.signal,
      });
      if (controller.signal.aborted) return;
      if (response.status === 449) {
        returnToQueue({ kind: 'expired' });
        return;
      }
      if (response.ok && (data?.status === 'APPROVED' || data?.status === 'REJECTED')) {
        // A competing decision may have won. Show the recorded outcome, not the clicked action.
        returnToQueue({ kind: 'decided', label: data.feature.label, status: data.status, decidedAt: data.decidedAt });
        return;
      }
      if (response.status === 409) {
        setDecisionError('This request is no longer eligible for approval. Check the current review options.');
        reloadDetail();
      } else {
        setNeedsRead(true);
        setDecisionError(response.status === 403 || response.status === 404
          ? 'This request is no longer available to review.' : unconfirmed);
      }
      void revalidateAfterResponse(response);
    } catch {
      if (controller.signal.aborted) return;
      setNeedsRead(true);
      setDecisionError(unconfirmed);
    } finally {
      if (!controller.signal.aborted) {
        activeWrite.current = undefined;
        setSaving(false);
      }
    }
  }

  const canDecide = detail?.status === 'REQUESTED' && !needsRead;
  return <>
    <AdminAccessIntro title="Privilege request review" description="Review the feature and the member’s stated reason." />
    <section className="workspace-card rbac-card rbac-review-card" aria-labelledby="review-detail-title">
      <div className="rbac-card-heading">
        <h2 id="review-detail-title">{detail?.feature.label ?? 'Request details'}</h2>
        {detail && !needsRead && <AccessBadge status={detail.status} />}
      </div>
      {readError && <p role="alert" className="workspace-error">{readError}</p>}
      {decisionError && <p ref={feedback} tabIndex={-1} role="alert" className="workspace-error">{decisionError}</p>}
      {!readError && !detail && <p role="status">Loading privilege request…</p>}
      {detail && !needsRead && <>
        <p className="rbac-feature">{detail.requesterLabel} · {detail.feature.privilege}</p>
        <p className="rbac-review-reason">{detail.reason}</p>
        {detail.status !== 'REQUESTED' && <p role="status">This request has already been {detail.status === 'APPROVED' ? 'approved' : 'rejected'}.
          {detail.decidedAt && <> <time dateTime={detail.decidedAt}>{new Date(detail.decidedAt).toLocaleString()}</time></>}</p>}
        {canDecide && !detail.allowedDecisions.length && <p role="status">No decision is available for this request.</p>}
        {canDecide && detail.allowedDecisions.length > 0 && <div className="workspace-form-actions rbac-request-footer">
          {detail.allowedDecisions.includes('APPROVE') && <button type="button" className="workspace-primary" disabled={saving}
            onClick={() => void decide('APPROVE')}>Approve and grant</button>}
          {detail.allowedDecisions.includes('REJECT') && <button type="button" className="workspace-secondary rbac-reject" disabled={saving}
            onClick={() => void decide('REJECT')}>Reject request</button>}
          {saving && <span role="status">Recording decision…</span>}
        </div>}
      </>}
      <div className="workspace-form-actions rbac-request-footer">
        <Link to={backToQueue}>Back to Access control</Link>
        {(readError || needsRead) && <button type="button" className="workspace-secondary" onClick={() => {
          setDecisionError('');
          reloadDetail();
        }}>Refresh request</button>}
      </div>
    </section>
  </>;
}
