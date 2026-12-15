import { useCallback, useEffect, useRef, type ReactNode } from 'react';
import { Link, useLocation } from 'react-router-dom';
import type { components } from '../../api/generated/rbac';
import { rbacClient } from '../../api/rbacClient';
import { RBAC, useEffectiveAccess } from '../../context/EffectiveAccessContext';
import { accessControlNavItem } from '../../WorkspaceLayout';
import { AccessBadge, AccessReadFeedback, useMemberAccessRead } from './memberAccess';

type RequestSummary = components['schemas']['RequestSummary'];
export type ReviewQueueFeedback = { kind: 'expired' } | {
  kind: 'decided'; label: string; status: 'APPROVED' | 'REJECTED'; decidedAt?: RequestSummary['decidedAt'];
};

export function reviewQueuePage(search: string) {
  const page = Number(new URLSearchParams(search).get('page'));
  return Number.isSafeInteger(page) && page >= 0 && page <= 2_147_483_647 ? page : 0;
}

export function reviewQueueSearch(page: number) {
  return page === 0 ? '' : `?page=${page}`;
}

export function AdminAccessIntro({ title, description }: { title: string; description: string }) {
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => { heading.current?.focus(); }, []);
  return <div className="workspace-intro">
    <p className="workspace-eyebrow">Administration</p>
    <h1 ref={heading} tabIndex={-1}>{title}</h1>
    <p>{description}</p>
  </div>;
}

function PrivilegeQueue({ page }: { page: number }) {
  const read = useCallback((signal: AbortSignal) => rbacClient.GET('/requests', {
    params: { query: { page } }, signal,
  }), [page]);
  const { state, reload } = useMemberAccessRead(read);
  return <section className="workspace-card rbac-card" aria-labelledby="privilege-queue-title">
    <h2 id="privilege-queue-title">Privilege requests</h2>
    {state.kind === 'ready' ? state.data.items.length > 0 ? <ul className="rbac-list">
      {state.data.items.map(({ requestRef, requesterLabel, feature }) => <li key={requestRef} className="rbac-row">
        <span className="rbac-feature-icon" aria-hidden="true">◇</span>
        <div className="rbac-feature"><strong>{feature.label}</strong><small>{requesterLabel} · {feature.privilege}</small></div>
        <Link className="workspace-secondary rbac-action" aria-label={`Review ${feature.label} for ${requesterLabel}`}
          to={`requests/${encodeURIComponent(requestRef)}${reviewQueueSearch(page)}`}>Review</Link>
      </li>)}
    </ul> : <p role="status">{page === 0 ? 'No pending requests.' : 'No pending requests on this page.'}</p> :
      <AccessReadFeedback kind={state.kind} label="Privilege request queue" />}
    {state.kind === 'ready' && (page > 0 || state.data.hasMore) && <nav className="workspace-form-actions rbac-pagination" aria-label="Queue pages">
      {page > 0 && <Link to={accessControlNavItem.to + reviewQueueSearch(page - 1)}>Previous page</Link>}
      <span>Page {page + 1}</span>
      {state.data.hasMore && <Link to={accessControlNavItem.to + reviewQueueSearch(page + 1)}>Next page</Link>}
    </nav>}
    {(state.kind === 'unavailable' || state.kind === 'denied') && <button type="button" className="workspace-secondary rbac-pagination" onClick={reload}>Refresh queue</button>}
  </section>;
}

function RoleCatalog({ canEditDefaults }: { canEditDefaults: boolean }) {
  const read = useCallback((signal: AbortSignal) => rbacClient.GET('/roles', { signal }), []);
  const { state, reload } = useMemberAccessRead(read);
  return <section className="workspace-card rbac-card" aria-labelledby="role-catalog-title">
    <h2 id="role-catalog-title">Role catalog</h2>
    {state.kind === 'ready' ? state.data.length > 0 ? <ul className="rbac-list">
      {state.data.map(({ role, description }) => <li key={role} className="rbac-row">
        <span className="rbac-feature-icon" aria-hidden="true">◈</span>
        <div className="rbac-feature"><strong>{role}</strong><small>{description}</small></div>
        {role === 'END_USER' && canEditDefaults && <Link className="workspace-secondary rbac-action"
          to={`${accessControlNavItem.to}/defaults`}>Edit</Link>}
      </li>)}
    </ul> : <p role="status">No built-in roles are configured.</p> :
      <AccessReadFeedback kind={state.kind} label="Role catalog" />}
    {(state.kind === 'unavailable' || state.kind === 'denied') && <button type="button" className="workspace-secondary rbac-pagination" onClick={reload}>Refresh roles</button>}
  </section>;
}

interface AccessControlProps {
  roleCatalog?: ReactNode;
  defaultPrivilegesAction?: ReactNode;
  assignRoleAction?: ReactNode;
}

export function AccessControlPage({ roleCatalog, defaultPrivilegesAction, assignRoleAction }: AccessControlProps) {
  const { search, state } = useLocation();
  const { allows } = useEffectiveAccess();
  const feedback = state as ReviewQueueFeedback | null;
  const canReview = allows(RBAC.requestReview);
  const canEditDefaults = allows(RBAC.defaultsWrite);
  const canAssignRole = allows(RBAC.roleWrite);
  const catalog = allows(RBAC.roleRead) ? (roleCatalog ?? <RoleCatalog canEditDefaults={canEditDefaults} />) : null;
  const editDefaults = canEditDefaults ? (defaultPrivilegesAction ?? <Link className="workspace-secondary rbac-action"
    to={`${accessControlNavItem.to}/defaults`}>Default privileges</Link>) : null;
  const assignRole = canAssignRole ? (assignRoleAction ?? <Link className="workspace-secondary rbac-action"
    to={`${accessControlNavItem.to}/assign-role`}>Assign role</Link>) : null;
  const description = (catalog || editDefaults || assignRole) && canReview
    ? 'Manage roles, default grants and privilege requests.'
    : canReview ? 'Review and decide pending privilege requests.' : 'Manage roles and default grants.';
  return <>
    <AdminAccessIntro title="Access control" description={description} />
    {feedback?.kind === 'expired' && <p role="status" className="rbac-queue-feedback">This request link expired. Select the request again from the refreshed queue if it is still pending.</p>}
    {feedback?.kind === 'decided' && <div role="status" className="rbac-queue-feedback">
      <p><strong>{feedback.label}</strong></p>
      <p>Recorded decision: {feedback.status === 'APPROVED' ? 'Approved' : 'Rejected'}{feedback.decidedAt && <> · <time dateTime={feedback.decidedAt}>{new Date(feedback.decidedAt).toLocaleString()}</time></>}</p>
    </div>}
    {(editDefaults || assignRole) && <div className="workspace-form-actions rbac-queue-feedback">{editDefaults}{assignRole}</div>}
    <div className="workspace-grid">
      {canReview && <PrivilegeQueue page={reviewQueuePage(search)} />}
      {catalog}
    </div>
  </>;
}
