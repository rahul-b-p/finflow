import { Link, Outlet } from 'react-router-dom';
import { useEffectiveAccess, type PrivilegeRequirement } from '../../context/EffectiveAccessContext';

/** Place below the session guard. The API remains authoritative. */
export function PrivilegeRoute({ required }: { required: PrivilegeRequirement }) {
  const { state, allows, refresh } = useEffectiveAccess();
  if (allows(required)) return <Outlet />;
  if (state.kind === 'checking') return <p role="status">Checking your access…</p>;

  const unavailable = state.kind === 'unavailable';
  return (
    <section className="workspace-card" aria-labelledby="privilege-route-title">
      <h1 id="privilege-route-title">{unavailable ? 'Access unavailable' : 'Access denied'}</h1>
      <p role="alert">{unavailable ? 'Access information is unavailable. Try refreshing.' : 'Access denied. You don’t have permission to open this page.'}</p>
      <div className="workspace-form-actions">
        <button className="workspace-secondary" type="button" onClick={() => void refresh()}>Refresh access</button>
        <Link to="/">Back to overview</Link>
      </div>
    </section>
  );
}
