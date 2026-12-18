import { useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import { Link, useLocation, useSearchParams } from 'react-router-dom';
import { AdminRequestError, adminClient } from '../../api/adminClient';
import type { components } from '../../api/generated/admin';

type AuditSource = components['schemas']['AuditSource'];
type AuditSummary = components['schemas']['AuditSummary'];
type AuditOperation = components['schemas']['AuditOperation'];

type FilterDraft = {
  module: string;
  entityType: string;
  actorRef: string;
  operation: '' | AuditOperation;
  from: string;
  to: string;
  maskedIp: string;
};

const EMPTY_DRAFT: FilterDraft = {
  module: '',
  entityType: '',
  actorRef: '',
  operation: '',
  from: '',
  to: '',
  maskedIp: '',
};

function draftFromParams(params: URLSearchParams): FilterDraft {
  const op = params.get('operation');
  return {
    module: params.get('module') ?? '',
    entityType: params.get('entityType') ?? '',
    actorRef: params.get('actorRef') ?? '',
    operation: op === 'INSERT' || op === 'UPDATE' || op === 'DELETE' ? op : '',
    from: params.get('from') ?? '',
    to: params.get('to') ?? '',
    maskedIp: params.get('maskedIp') ?? '',
  };
}

function initialFilters(state: unknown, params: URLSearchParams): FilterDraft {
  const saved = (state as { auditFilters?: FilterDraft } | null)?.auditFilters;
  return saved ? { ...saved } : draftFromParams(params);
}

export function formatUtcTimestamp(iso: string): string {
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) {
    return iso;
  }
  return `${parsed.toISOString().slice(0, 19).replace('T', ' ')} UTC`;
}

function buildQuery(draft: FilterDraft, cursor?: string) {
  return {
    ...(cursor ? { cursor } : {}),
    ...(draft.module ? { module: draft.module } : {}),
    ...(draft.entityType ? { entityType: draft.entityType } : {}),
    ...(draft.actorRef.trim() ? { actorRef: draft.actorRef.trim() } : {}),
    ...(draft.operation ? { operation: draft.operation } : {}),
    ...(draft.from ? { from: draft.from } : {}),
    ...(draft.to ? { to: draft.to } : {}),
    ...(draft.maskedIp.trim() ? { maskedIp: draft.maskedIp.trim() } : {}),
  };
}

export function AuditTrailPage() {
  const [searchParams] = useSearchParams();
  const location = useLocation();
  const [applied, setApplied] = useState<FilterDraft>(() => initialFilters(location.state, searchParams));

  const [draft, setDraft] = useState<FilterDraft>(applied);
  const [sources, setSources] = useState<AuditSource[]>([]);
  const [items, setItems] = useState<AuditSummary[]>([]);
  const [nextCursor, setNextCursor] = useState<string | undefined>(undefined);
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const heading = useRef<HTMLHeadingElement>(null);

  useEffect(() => {
    heading.current?.focus();
  }, []);

  useEffect(() => {
    let active = true;
    adminClient.listAuditSources()
      .then((list) => {
        if (active) setSources(list);
      })
      .catch(() => {
        // Initial revisions fetch reports any API failure to the user.
      });
    return () => { active = false; };
  }, []);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(null);
    adminClient.listAuditRevisions(buildQuery(applied))
      .then((page) => {
        if (!active) return;
        setItems(page.items);
        setNextCursor(page.nextCursor);
      })
      .catch((err) => {
        if (!active) return;
        setItems([]);
        setNextCursor(undefined);
        setError(err instanceof Error ? err.message : 'Unable to load audit events.');
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => { active = false; };
  }, [applied]);

  const moduleOptions = useMemo(() => {
    const names = sources.map((s) => s.module);
    return draft.module && !names.includes(draft.module) ? [draft.module, ...names] : names;
  }, [draft.module, sources]);

  const entityOptions = useMemo(() => {
    if (!draft.module) return [];
    const list = sources.find((s) => s.module === draft.module)?.entityTypes ?? [];
    return draft.entityType && !list.includes(draft.entityType) ? [draft.entityType, ...list] : list;
  }, [draft.module, draft.entityType, sources]);

  function onModuleChange(nextModule: string) {
    const validEntities = sources.find((s) => s.module === nextModule)?.entityTypes ?? [];
    setDraft((prev) => ({
      ...prev,
      module: nextModule,
      entityType: nextModule && validEntities.includes(prev.entityType) ? prev.entityType : '',
    }));
  }

  function onApply(event: FormEvent) {
    event.preventDefault();
    if (draft.from && draft.to && draft.from > draft.to) {
      setError('From date must be on or before To date (UTC).');
      return;
    }
    setError(null);
    setApplied({
      module: draft.module,
      entityType: draft.module ? draft.entityType : '',
      actorRef: draft.actorRef.trim(),
      operation: draft.operation,
      from: draft.from,
      to: draft.to,
      maskedIp: draft.maskedIp.trim(),
    });
  }

  function onReset() {
    setError(null);
    setDraft(EMPTY_DRAFT);
    setApplied(EMPTY_DRAFT);
  }

  async function onLoadMore() {
    if (!nextCursor || loadingMore) return;
    setLoadingMore(true);
    setError(null);
    try {
      const page = await adminClient.listAuditRevisions(buildQuery(applied, nextCursor));
      setItems((prev) => [...prev, ...page.items]);
      setNextCursor(page.nextCursor);
    } catch (err) {
      if (err instanceof AdminRequestError && err.recovery !== 'none') {
        setNextCursor(undefined);
        setError('Pagination reference expired. Apply filters to reload from the start.');
      } else {
        setError(err instanceof Error ? err.message : 'Unable to load additional events.');
      }
    } finally {
      setLoadingMore(false);
    }
  }

  return (
    <div className="workspace-stack">
      <header className="workspace-page-header">
        <p className="workspace-eyebrow">Administration</p>
        <h1 ref={heading} tabIndex={-1} className="workspace-heading">Audit trail</h1>
        <p className="workspace-subtitle">Filter masked operational events across modules.</p>
      </header>

      <section className="workspace-card" aria-labelledby="audit-filters-heading">
        <h2 id="audit-filters-heading">Search events</h2>
        <p className="workspace-hint">Dates apply as inclusive UTC calendar boundaries. Actor and IP address match displayed privacy-safe values.</p>

        <form className="audit-filter-grid" onSubmit={onApply}>
          <label className="workspace-field">
            <span>Module</span>
            <select
              value={draft.module}
              onChange={(e) => onModuleChange(e.target.value)}
            >
              <option value="">All modules</option>
              {moduleOptions.map((mod) => (
                <option key={mod} value={mod}>{mod}</option>
              ))}
            </select>
          </label>

          <label className="workspace-field">
            <span>Entity</span>
            <select
              value={draft.entityType}
              disabled={!draft.module}
              onChange={(e) => setDraft((prev) => ({ ...prev, entityType: e.target.value }))}
            >
              <option value="">{draft.module ? 'All entities' : 'Select module first'}</option>
              {entityOptions.map((entity) => (
                <option key={entity} value={entity}>{entity}</option>
              ))}
            </select>
          </label>

          <label className="workspace-field">
            <span>Actor</span>
            <input
              type="text"
              value={draft.actorRef}
              onChange={(e) => setDraft((prev) => ({ ...prev, actorRef: e.target.value }))}
              placeholder="v1:..."
            />
          </label>

          <label className="workspace-field">
            <span>Operation</span>
            <select
              value={draft.operation}
              onChange={(e) => setDraft((prev) => ({ ...prev, operation: e.target.value as FilterDraft['operation'] }))}
            >
              <option value="">All operations</option>
              <option value="INSERT">INSERT</option>
              <option value="UPDATE">UPDATE</option>
              <option value="DELETE">DELETE</option>
            </select>
          </label>

          <label className="workspace-field">
            <span>From</span>
            <input
              type="date"
              value={draft.from}
              onChange={(e) => setDraft((prev) => ({ ...prev, from: e.target.value }))}
            />
          </label>

          <label className="workspace-field">
            <span>To</span>
            <input
              type="date"
              value={draft.to}
              onChange={(e) => setDraft((prev) => ({ ...prev, to: e.target.value }))}
            />
          </label>

          <label className="workspace-field">
            <span>IP address</span>
            <input
              type="text"
              value={draft.maskedIp}
              onChange={(e) => setDraft((prev) => ({ ...prev, maskedIp: e.target.value }))}
              placeholder="198.51.100.0/24 or 2001:db8:1::/48"
            />
          </label>

          <div className="workspace-form-actions audit-filter-actions">
            <button type="submit" className="workspace-primary">Apply filters</button>
            <button type="button" className="workspace-secondary" onClick={onReset}>Reset</button>
          </div>
        </form>

        {error && <p role="alert" className="workspace-error">{error}</p>}
      </section>

      <section className="workspace-card" aria-labelledby="audit-results-heading">
        <h2 id="audit-results-heading" className="workspace-eyebrow">Events</h2>
        {loading ? (
          <p role="status">Loading audit events…</p>
        ) : items.length === 0 ? (
          <p className="workspace-empty">No matching audit revisions found for the selected filters.</p>
        ) : (
          <div className="audit-table-wrap">
            <table className="audit-table">
              <thead>
                <tr>
                  <th scope="col">MODULE / ENTITY</th>
                  <th scope="col">ACTOR</th>
                  <th scope="col">OPERATION</th>
                  <th scope="col">TIME (UTC)</th>
                  <th scope="col">IP</th>
                  <th scope="col">Inspect</th>
                </tr>
              </thead>
              <tbody>
                {items.map((item) => (
                  <tr key={item.revisionRef}>
                    <td>
                      <div className="audit-module-cell">
                        <strong>{item.module}</strong>
                        <span>{item.entityType}</span>
                      </div>
                    </td>
                    <td className="audit-mono">{item.actorRef ?? 'Unavailable'}</td>
                    <td>{item.operation}</td>
                    <td>{formatUtcTimestamp(item.occurredAt)}</td>
                    <td className="audit-mono">{item.maskedIp ?? 'Unavailable'}</td>
                    <td>
                      <Link
                        className="workspace-action-link"
                        to={`/admin/audit/${encodeURIComponent(item.revisionRef)}`}
                        state={{ backTo: `/admin/audit${location.search}`, auditFilters: applied }}
                      >
                        Inspect
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {nextCursor && (
          <div className="workspace-form-actions">
            <button
              type="button"
              className="workspace-secondary"
              disabled={loadingMore}
              onClick={() => void onLoadMore()}
            >
              {loadingMore ? 'Loading more…' : 'Load more'}
            </button>
          </div>
        )}
      </section>
    </div>
  );
}
