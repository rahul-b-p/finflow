import type { ReactNode } from 'react';

interface WorkspaceLayoutProps {
  workspace: string;
  activePage: string;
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
          <span className="workspace-mobile-brand"><Brand /></span>
          {account}
        </header>
        <main className="workspace-content">{children}</main>
      </div>
    </div>
  );
}
