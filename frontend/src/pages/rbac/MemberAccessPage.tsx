import { useCallback, useState } from 'react';
import { Link, useLocation } from 'react-router-dom';
import { rbacClient } from '../../api/rbacClient';
import { RBAC, useEffectiveAccess } from '../../context/EffectiveAccessContext';
import { memberAccessPath } from '../../MemberHome';
import { AccessBadge, AccessReadFeedback, MemberAccessIntro, canRequestFeature, readFeatures, useMemberAccessRead } from './memberAccess';

const dateFormat = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeZone: 'UTC' });

export function MemberAccessPage() {
  const { allows, refresh } = useEffectiveAccess();
  const location = useLocation();
  const features = useMemberAccessRead(readFeatures);
  const [page, setPage] = useState(0);
  const readHistory = useCallback((signal: AbortSignal) => rbacClient.GET('/me/requests', {
    params: { query: { page } }, signal,
  }), [page]);
  const history = useMemberAccessRead(readHistory);
  const [showConfirmation, setShowConfirmation] = useState(location.state?.requestSubmitted === true);

  function refreshPage() {
    setShowConfirmation(false);
    void refresh();
    features.reload();
    setPage(0);
    history.reload();
  }

  return <>
    <MemberAccessIntro title="Feature access" description="See granted privileges and request additional features." />
    {showConfirmation && <p className="rbac-notice" role="status">Request submitted. An administrator must approve it before access is granted.</p>}
    <section className="workspace-card rbac-card" aria-labelledby="member-features-title">
      <div className="rbac-card-heading">
        <h2 id="member-features-title">Available features</h2>
        <button className="workspace-secondary" type="button" onClick={refreshPage}>Refresh access</button>
      </div>
      {features.state.kind !== 'ready' ? <AccessReadFeedback kind={features.state.kind} label="Feature access" /> :
        features.state.data.length === 0 ? <p>No features are available.</p> : (
          <ul className="rbac-list">
            {features.state.data.map((feature) => {
              const canRequest = allows(RBAC.requestCreate) && canRequestFeature(feature);
              return <li className="rbac-row" key={feature.privilege}>
                <span className="rbac-feature-icon" aria-hidden="true">◇</span>
                <div className="rbac-feature"><strong>{feature.label}</strong><small>{feature.privilege}</small></div>
                <div className="rbac-row-actions">
                  {(!canRequest || feature.accessStatus !== 'AVAILABLE') && <AccessBadge status={feature.accessStatus} />}
                  {canRequest && <Link className="workspace-secondary rbac-action" aria-label={`Request access to ${feature.label}`}
                    to={`${memberAccessPath}/request/${encodeURIComponent(feature.privilege)}`}>Request access</Link>}
                </div>
              </li>;
            })}
          </ul>
        )}
    </section>
    <section className="workspace-card rbac-card" aria-labelledby="member-history-title">
      <h2 id="member-history-title">Request history</h2>
      {history.state.kind !== 'ready' ? <AccessReadFeedback kind={history.state.kind} label="Request history" /> : <>
        {history.state.data.items.length === 0 ? <p>No requests on this page.</p> : (
          <ul className="rbac-list">
            {history.state.data.items.map((request) => (
              <li className="rbac-row rbac-history-row" key={request.requestRef}>
                <div className="rbac-feature"><strong>{request.feature.label}</strong>
                  <small>Submitted <time dateTime={request.submittedAt}>{dateFormat.format(new Date(request.submittedAt))}</time>
                    {request.decidedAt && <> · Decided <time dateTime={request.decidedAt}>{dateFormat.format(new Date(request.decidedAt))}</time></>}
                  </small>
                </div>
                <div className="rbac-row-actions"><AccessBadge status={request.status} /></div>
              </li>
            ))}
          </ul>
        )}
        {(page > 0 || history.state.data.hasMore) && <div className="workspace-form-actions rbac-pagination">
          <button className="workspace-secondary" type="button" disabled={page === 0} onClick={() => setPage(page - 1)}>Previous</button>
          <span>Page {page + 1}</span>
          <button className="workspace-secondary" type="button" disabled={!history.state.data.hasMore} onClick={() => setPage(page + 1)}>Next</button>
        </div>}
      </>}
    </section>
  </>;
}
