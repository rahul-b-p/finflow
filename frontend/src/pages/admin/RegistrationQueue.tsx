import { useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { adminClient, AdminRequestError } from '../../api/adminClient';
import type { components } from '../../api/generated/admin';
import { peopleNavItem } from '../../WorkspaceLayout';

type RegistrationPage = components['schemas']['RegistrationPage'];
type PageRequest = { cursor?: string; recoveryMessage?: string };

export function RegistrationIntro({ title, description, focusOnMount = true }: {
  title: string;
  description: string;
  focusOnMount?: boolean;
}) {
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    if (focusOnMount) heading.current?.focus();
  }, [focusOnMount]);
  return <header className="workspace-intro">
    <p className="workspace-eyebrow">Administration</p>
    <h1 ref={heading} tabIndex={-1}>{title}</h1>
    <p>{description}</p>
  </header>;
}

export function RegistrationTime({ value }: { value: string }) {
  return <time dateTime={value}>{new Date(value).toLocaleString()}</time>;
}

export function RegistrationQueue({ title }: { title: string }) {
  const heading = useRef<HTMLHeadingElement>(null);
  const [request, setRequest] = useState<PageRequest>({});
  const [page, setPage] = useState<RegistrationPage>();
  const [error, setError] = useState('');

  useEffect(() => {
    let current = true;
    const query = request.cursor ? { cursor: request.cursor } : undefined;
    void adminClient.listPendingRegistrations(query).then((data) => {
      if (current) setPage(data);
    }).catch((error: unknown) => {
      if (!current) return;
      if (request.cursor && error instanceof AdminRequestError && error.recovery === 'clear-and-reload') {
        setRequest({ recoveryMessage: 'This queue page is no longer available. Returning to the first page.' });
      } else {
        setError(error instanceof AdminRequestError ? error.message : 'The registration queue could not be loaded.');
      }
    });
    return () => { current = false; };
  }, [request]);

  function openPage(cursor?: string) {
    heading.current?.focus();
    setPage(undefined);
    setError('');
    setRequest({ cursor });
  }

  return <section className="workspace-card registration-card" aria-labelledby="registration-queue-title">
    <h2 id="registration-queue-title" ref={heading} tabIndex={-1}>{title}</h2>
    {request.recoveryMessage && <p role="alert" className="workspace-error">{request.recoveryMessage}</p>}
    {error ? <>
      <p role="alert" className="workspace-error">{error}</p>
      <button type="button" className="workspace-secondary" onClick={() => openPage()}>Reload queue</button>
    </> : !page ? <p role="status">Loading registrations…</p> : <>
      {page.items.length > 0 ? <ul className="registration-list">
        {page.items.map(({ registrationRef, applicantName, submittedAt }) => <li key={registrationRef}>
          <div>
            <strong>{applicantName}</strong>
            <p>Submitted <RegistrationTime value={submittedAt} /></p>
          </div>
          <Link className="workspace-secondary registration-action" aria-label={`Review registration for ${applicantName}`}
            to={`${peopleNavItem.to}/registrations/${encodeURIComponent(registrationRef)}`}>Review</Link>
        </li>)}
      </ul> : <p role="status">{request.cursor ? 'No pending registrations on this page.' : 'No pending registrations.'}</p>}
      {(request.cursor || page.nextCursor) && <div className="workspace-form-actions">
        {request.cursor && <button type="button" className="workspace-secondary" onClick={() => openPage()}>First page</button>}
        {page.nextCursor && <button type="button" className="workspace-secondary" onClick={() => openPage(page.nextCursor)}>Next page</button>}
      </div>}
    </>}
  </section>;
}
