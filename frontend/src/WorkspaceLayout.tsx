import { useEffect, useId, useRef, useState, type ReactNode } from 'react';
import { NavLink, Outlet } from 'react-router-dom';
import { useAuth } from './context/AuthContext';
import { RBAC, useEffectiveAccess, type PrivilegeRequirement } from './context/EffectiveAccessContext';

export interface WorkspaceNavItem {
  label: string;
  to: string;
  end?: boolean;
  requires?: PrivilegeRequirement;
}

export const accessControlNavItem: WorkspaceNavItem = {
  label: 'Access control',
  to: '/admin/access-control',
  requires: [RBAC.requestReview, RBAC.roleRead, RBAC.defaultsWrite, RBAC.roleWrite],
};

export const registrationRead = 'ADMIN:REGISTRATION_READ';
export const accountRead = 'ADMIN:ACCOUNT_READ';
export const auditRead = 'ADMIN:AUDIT_READ';
export const configRead = 'ADMIN:CONFIG_READ';
export const operationsOverviewNavItem = { label: 'Overview', to: '/admin', end: true, requires: registrationRead };
export const peopleNavItem: WorkspaceNavItem = {
  label: 'People',
  to: '/admin/people',
  requires: [registrationRead, accountRead],
};
export const auditTrailNavItem: WorkspaceNavItem = {
  label: 'Audit trail',
  to: '/admin/audit',
  requires: auditRead,
};
export const configurationNavItem: WorkspaceNavItem = {
  label: 'Configuration',
  to: '/admin/configuration',
  requires: configRead,
};

const adminNavigation = [operationsOverviewNavItem, peopleNavItem, accessControlNavItem, auditTrailNavItem, configurationNavItem,
  { label: 'Member overview', to: '/', end: true }];

export function AdminWorkspaceLayout() {
  const { logout } = useAuth();
  const [leaving, setLeaving] = useState(false);
  async function leave() {
    setLeaving(true);
    try { await logout(); } finally { setLeaving(false); }
  }
  return <WorkspaceLayout workspace="Admin workspace"
    navigation={<WorkspaceNavigation label="Admin navigation" items={adminNavigation} />}
    account={<button className="workspace-secondary" type="button" onClick={() => void leave()} disabled={leaving}>
      {leaving ? 'Signing out…' : 'Sign out'}
    </button>}>
    <Outlet />
  </WorkspaceLayout>;
}

export function WorkspaceNavigation({ label, items }: { label: string; items: readonly WorkspaceNavItem[] }) {
  const { allows } = useEffectiveAccess();
  return <nav className="workspace-nav" aria-label={label}>
    {items.filter(({ requires }) => !requires || allows(requires)).map(({ label, to, end }) => (
      <NavLink key={to} to={to} end={end} className={({ isActive }) => isActive ? 'workspace-active' : undefined}>
        {label}
      </NavLink>
    ))}
  </nav>;
}

interface WorkspaceLayoutProps {
  workspace: string;
  activePage?: string;
  children: ReactNode;
  account?: ReactNode;
  navigation?: ReactNode;
}

function Brand() {
  return (
    <span className="workspace-brand">
      <svg width="35" height="35" viewBox="0 0 36 36" aria-hidden="true">
        <rect width="36" height="36" rx="10" fill="var(--ff-color-accent)" />
        <path d="M8 25L18 9h6L14 25z M19 25l7-11h5l-7 11z" fill="var(--ff-color-primary)" />
      </svg>
      FinFlow
    </span>
  );
}

export function WorkspaceLayout({ workspace, activePage, children, account, navigation }: WorkspaceLayoutProps) {
  const menuId = useId();
  const [menuOpen, setMenuOpen] = useState(false);
  const menuToggle = useRef<HTMLButtonElement>(null);
  const mobileMenu = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (menuOpen) mobileMenu.current?.querySelector('a')?.focus();
  }, [menuOpen]);
  return (
    <div className="workspace">
      <aside className="workspace-sidebar" aria-label={workspace}>
        <Brand />
        <p className="workspace-eyebrow">{workspace}</p>
        {navigation ?? <span className="workspace-active" aria-current="page">{activePage}</span>}
      </aside>
      <div className="workspace-body">
        <header className="workspace-header">
          <span className="workspace-crumb">FinFlow / {workspace}</span>
          <div className="workspace-mobile-brand">
            {navigation && <button ref={menuToggle} className="workspace-secondary workspace-menu-toggle" type="button"
              aria-expanded={menuOpen} aria-controls={menuId} onClick={() => setMenuOpen(!menuOpen)}>Menu</button>}
            <Brand />
          </div>
          {account}
        </header>
        {navigation && <div ref={mobileMenu} id={menuId} className="workspace-mobile-nav" hidden={!menuOpen}
          onKeyDown={(event) => {
            if (event.key === 'Escape') {
              setMenuOpen(false);
              menuToggle.current?.focus();
            }
          }}
          onClick={(event) => {
            if (event.target instanceof Element && event.target.closest('a')) {
              setMenuOpen(false);
              menuToggle.current?.focus();
            }
          }}>
          {navigation}
        </div>}
        <main className="workspace-content">{children}</main>
      </div>
    </div>
  );
}
