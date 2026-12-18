import { useEffect, useState } from 'react';
import { adminClient, AdminRequestError } from '../../api/adminClient';
import { RegistrationIntro, RegistrationQueue } from './RegistrationQueue';

export function OperationsOverviewPage() {
  const [count, setCount] = useState<number>();
  const [error, setError] = useState('');
  const [version, setVersion] = useState(0);

  useEffect(() => {
    let current = true;
    void adminClient.getOperationsOverview().then(({ pendingRegistrations }) => {
      if (current) setCount(pendingRegistrations);
    }).catch((error: unknown) => {
      if (current) setError(error instanceof AdminRequestError ? error.message : 'The pending registration count could not be loaded.');
    });
    return () => { current = false; };
  }, [version]);

  return <>
    <RegistrationIntro title="Operations overview" description="Monitor and review pending registrations." />
    <section className="workspace-card registration-card" aria-labelledby="registration-count-title">
      <h2 id="registration-count-title" className="workspace-eyebrow">Awaiting approval</h2>
      {error ? <>
        <p role="alert" className="workspace-error">{error}</p>
        <button type="button" className="workspace-secondary" onClick={() => {
          setError('');
          setVersion((value) => value + 1);
        }}>Reload count</button>
      </> : count === undefined ? <p role="status">Loading pending registration count…</p> :
        <p className="registration-count">{count}</p>}
    </section>
    <RegistrationQueue title="Approval queue" />
  </>;
}
