import { Link } from 'react-router-dom';
import type { WorkspaceSession } from './context/AuthContext';
import { WorkspaceLayout } from './WorkspaceLayout';

const sections = [
  { id: 'activity', title: 'Payment activity', description: 'Payment activity is not available yet.' },
  { id: 'schedule', title: 'Upcoming schedule', description: 'Your payment schedule is not available yet.' },
  { id: 'services', title: 'My services', description: 'Your subscribed services are not available yet.' },
  { id: 'recent', title: 'Recent payments', description: 'Your payment history is not available yet.' },
];

export function MemberHome({ user, onLeave, leaving = false }: {
  user: WorkspaceSession['user'];
  onLeave: () => void;
  leaving?: boolean;
}) {
  const name = [user.firstName, user.lastName].filter(Boolean).join(' ');
  const initials = `${user.firstName?.[0] ?? ''}${user.lastName?.[0] ?? ''}`.toUpperCase();

  return (
    <WorkspaceLayout
      workspace="Member workspace"
      activePage="Overview"
      navigation={(
        <nav className="workspace-nav" aria-label="Member navigation">
          <a className="workspace-active" href="#overview" aria-current="page">Overview</a>
          <a href="#services">My services</a>
          <a href="#recent">Recent payments</a>
        </nav>
      )}
      account={(
        <div className="workspace-account">
          {name && <span className="workspace-avatar" title={name} aria-label={name}>{initials}</span>}
          <button className="workspace-secondary" type="button" onClick={onLeave} disabled={leaving}>
            {leaving ? 'Logging out…' : 'Log out on all devices'}
          </button>
        </div>
      )}
    >
      <div className="workspace-intro" id="overview">
        <p className="workspace-eyebrow">Personal finance</p>
        <h1>Financial overview</h1>
        <p>Your services, upcoming payments and recent activity.</p>
        <Link to="/account/mfa">Manage multi-factor authentication</Link>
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
    </WorkspaceLayout>
  );
}
