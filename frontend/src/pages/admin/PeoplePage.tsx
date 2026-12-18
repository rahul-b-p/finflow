import { useEffect, useId, useRef, useState, type FormEvent } from 'react';
import { Link, useLocation } from 'react-router-dom';
import { adminClient, AdminRequestError } from '../../api/adminClient';
import type { components } from '../../api/generated/admin';
import { useEffectiveAccess } from '../../context/EffectiveAccessContext';
import { accountRead, peopleNavItem, registrationRead } from '../../WorkspaceLayout';
import { RegistrationIntro, RegistrationQueue } from './RegistrationQueue';

export type RegistrationFeedback = { kind: 'decision' | 'error'; message: string };

type AccountPage = components['schemas']['AccountPage'];
type DirectorySearch = components['schemas']['DirectorySearch'];
type AccountStatus = components['schemas']['AccountStatus'];

export const accountStatusLabels: Record<AccountStatus, string> = {
  PENDING_APPROVAL: 'Pending approval',
  ACTIVE: 'Active',
  REJECTED: 'Rejected',
  SUSPENDED: 'Suspended',
  DELETED: 'Deleted',
};

type SearchState = {
  mode?: DirectorySearch['mode'];
  term?: string;
  cursor?: string;
  recoveryMessage?: string;
  version: number;
};

const initialSearch: SearchState = { version: 0 };

function classifySearchTerm(rawTerm: string): Pick<DirectorySearch, 'mode' | 'term'> {
  const trimmed = rawTerm.trim();
  if (!trimmed) return {};
  return {
    mode: trimmed.includes('@') ? 'REGISTERED_EMAIL' : 'DISPLAY_NAME',
    term: trimmed,
  };
}

export function PeoplePage() {
  const { state } = useLocation();
  const { allows } = useEffectiveAccess();
  const feedback = (state?.registrationFeedback ?? state?.peopleFeedback) as RegistrationFeedback | undefined;
  const canReadRegistrations = allows(registrationRead);
  const canReadAccounts = allows(accountRead);
  const description = canReadRegistrations && canReadAccounts
    ? 'Review registrations and manage account access.'
    : canReadAccounts
      ? 'Search the user directory and manage accounts.'
      : 'Review pending account registrations.';

  return <>
    <RegistrationIntro title="People" description={description} />
    {feedback && <p className={`registration-feedback registration-feedback--${feedback.kind}`}
      role={feedback.kind === 'error' ? 'alert' : 'status'}>{feedback.message}</p>}
    {canReadRegistrations && <RegistrationQueue title="Registration queue" />}
    {canReadAccounts && <UserDirectory />}
  </>;
}

function UserDirectory() {
  const heading = useRef<HTMLHeadingElement>(null);
  const searchId = useId();
  const [draftTerm, setDraftTerm] = useState('');
  const [query, setQuery] = useState<SearchState>(initialSearch);
  const [page, setPage] = useState<AccountPage>();
  const [error, setError] = useState('');

  useEffect(() => {
    let current = true;
    const body: DirectorySearch = { size: 25 };
    if (query.mode && query.term !== undefined) {
      body.mode = query.mode;
      body.term = query.term;
    }
    if (query.cursor) body.cursor = query.cursor;

    void adminClient.searchManagedAccounts(body).then((data) => {
      if (current) setPage(data);
    }).catch((err: unknown) => {
      if (!current) return;
      if (query.cursor && err instanceof AdminRequestError && err.recovery === 'clear-and-reload') {
        setPage(undefined);
        setQuery((prev) => ({
          mode: prev.mode,
          term: prev.term,
          recoveryMessage: 'This directory page is no longer available. Returning to the first page.',
          version: prev.version + 1,
        }));
      } else {
        setError(err instanceof AdminRequestError ? err.message : 'The user directory could not be loaded.');
      }
    });
    return () => { current = false; };
  }, [query]);

  function runSearch(event: FormEvent) {
    event.preventDefault();
    const next = classifySearchTerm(draftTerm);
    setPage(undefined);
    setError('');
    setQuery((prev) => ({ ...next, version: prev.version + 1 }));
  }

  function clearSearch() {
    setDraftTerm('');
    setPage(undefined);
    setError('');
    setQuery((prev) => ({ version: prev.version + 1 }));
  }

  function openPage(cursor?: string) {
    heading.current?.focus();
    setPage(undefined);
    setError('');
    setQuery((prev) => ({ mode: prev.mode, term: prev.term, cursor, version: prev.version + 1 }));
  }

  const filtered = query.mode !== undefined;

  return <section className="workspace-card registration-card" aria-labelledby="user-directory-title">
    <h2 id="user-directory-title" ref={heading} tabIndex={-1}>User directory</h2>
    <form className="workspace-form people-search-form" onSubmit={runSearch}>
      <div>
        <label htmlFor={searchId}>Search users</label>
        <input id={searchId} type="text" value={draftTerm} onChange={(event) => setDraftTerm(event.target.value)}
          placeholder="Search by display name or exact email" />
      </div>
      <div className="workspace-form-actions">
        <button type="submit" className="workspace-primary">Search</button>
      </div>
    </form>
    {query.recoveryMessage && <p role="alert" className="workspace-error">{query.recoveryMessage}</p>}
    {error ? <>
      <p role="alert" className="workspace-error">{error}</p>
      <button type="button" className="workspace-secondary" onClick={() => openPage()}>Reload directory</button>
    </> : !page ? <p role="status">Loading accounts…</p> : <>
      {page.items.length > 0 ? <ul className="registration-list">
        {page.items.map(({ accountRef, displayName, status }) => <li key={accountRef}>
          <div>
            <strong>{displayName}</strong>
            <p className="people-row-status">
              <span className={`registration-status${status === 'ACTIVE' ? ' registration-status--active' : status === 'SUSPENDED' ? ' registration-status--pending' : ''}`}>
                {accountStatusLabels[status]}
              </span>
            </p>
          </div>
          <Link className="workspace-secondary registration-action" aria-label={`Manage ${displayName}`}
            to={`${peopleNavItem.to}/${encodeURIComponent(accountRef)}`}>Manage</Link>
        </li>)}
      </ul> : <p role="status" className={filtered ? 'people-empty-note' : undefined}>
        {filtered ? 'No matching users.' : query.cursor ? 'No accounts on this page.' : 'No accounts found.'}
      </p>}
      {(filtered || query.cursor || page.nextCursor) && <div className="workspace-form-actions">
        {filtered && <button type="button" className="workspace-secondary" onClick={clearSearch}>Clear search</button>}
        {query.cursor && <button type="button" className="workspace-secondary" onClick={() => openPage()}>First page</button>}
        {page.nextCursor && <button type="button" className="workspace-secondary" onClick={() => openPage(page.nextCursor)}>Next page</button>}
      </div>}
    </>}
  </section>;
}
