import { useState, type ReactNode } from 'react';
import { Link, Outlet } from 'react-router-dom';
import { useAuth, type WorkspaceSession } from './context/AuthContext';
import { RBAC, useEffectiveAccess } from './context/EffectiveAccessContext';
import { WorkspaceLayout, WorkspaceNavigation, accessControlNavItem } from './WorkspaceLayout';

export const memberAccessPath = '/access';
const memberNavigation = [
  { label: 'Overview', to: '/', end: true },
  { label: 'Feature access', to: memberAccessPath, requires: RBAC.featureRead },
  accessControlNavItem,
];

const sections = [
  { id: 'activity', title: 'Payment activity', description: 'Payment activity is not available yet.' },
  { id: 'schedule', title: 'Upcoming schedule', description: 'Your payment schedule is not available yet.' },
  { id: 'services', title: 'My services', description: 'Your subscribed services are not available yet.' },
  { id: 'recent', title: 'Recent payments', description: 'Your payment history is not available yet.' },
];

type MemberAccountProps = { user: WorkspaceSession['user']; onLeave: () => void; leaving?: boolean };

function MemberWorkspace({ user, onLeave, leaving, children }: MemberAccountProps & { children: ReactNode }) {
  const name = [user.firstName, user.lastName].filter(Boolean).join(' ');
  const initials = `${user.firstName?.[0] ?? ''}${user.lastName?.[0] ?? ''}`.toUpperCase();

  return (
    <WorkspaceLayout
      workspace="Member workspace"
      activePage="Overview"
      navigation={<WorkspaceNavigation label="Member navigation" items={memberNavigation} />}
      account={(
        <div className="workspace-account">
          {name && <span className="workspace-avatar" title={name} aria-label={name}>{initials}</span>}
          <button className="workspace-secondary" type="button" onClick={onLeave} disabled={leaving}>
            {leaving ? 'Logging out…' : 'Log out on all devices'}
          </button>
        </div>
      )}
    >{children}</WorkspaceLayout>
  );
}

export function MemberAccessLayout() {
  const { state, logout } = useAuth();
  const [leaving, setLeaving] = useState(false);
  if (state.kind !== 'signed-in') return null;
  async function leave() {
    setLeaving(true);
    try { await logout(); } finally { setLeaving(false); }
  }
  return <MemberWorkspace user={state.session.user} onLeave={() => void leave()} leaving={leaving}><Outlet /></MemberWorkspace>;
}

export function MemberHome(props: MemberAccountProps) {
  const { state, refresh } = useEffectiveAccess();
  return (
    <MemberWorkspace {...props}>
      <div className="workspace-intro" id="overview">
        <p className="workspace-eyebrow">Personal finance</p>
        <h1>Financial overview</h1>
        <p>Your services, upcoming payments and recent activity.</p>
        <Link to="/account/mfa">Manage multi-factor authentication</Link>
        {state.kind === 'unavailable' && <div className="workspace-form-actions">
          <p role="status">Feature navigation is unavailable.</p>
          <button className="workspace-secondary" type="button" onClick={() => void refresh()}>Refresh access</button>
        </div>}
      </div>
      <div className="workspace-grid workspace-overview">
        <section className="workspace-hero" aria-labelledby="upcoming-title">
          <h2 id="upcoming-title" className="workspace-eyebrow">Upcoming payments</h2>
          <p className="workspace-hero-title">Payment schedule</p>
          <a href="#schedule">View schedule <span aria-hidden="true">→</span></a>
        </section>
        {sections.map(({ id, title, description }) => (
          <section key={id} id={id} className="workspace-card" aria-labelledby={`${id}-title`}>
            <h2 id={`${id}-title`}>{title}</h2>
            <p>{description}</p>
          </section>
        ))}
      </div>
    </MemberWorkspace>
  );
}
