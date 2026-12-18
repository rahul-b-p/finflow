import { useEffect, useRef, useState } from 'react';
import { Link, useLocation, useParams } from 'react-router-dom';
import { AdminRequestError, adminClient } from '../../api/adminClient';
import type { components } from '../../api/generated/admin';
import { formatUtcTimestamp } from './AuditTrailPage';

type AuditDetail = components['schemas']['AuditDetail'];
type FieldValue = components['schemas']['FieldValue'];

function formatEntityHeading(entityType: string): string {
  const spaced = entityType.toLowerCase().replace(/_/g, ' ');
  return spaced.charAt(0).toUpperCase() + spaced.slice(1);
}

function FieldSlot({ value }: { value: FieldValue }) {
  switch (value.state) {
    case 'VALUE':
      return value.displayValue === null || value.displayValue === undefined
        ? <span className="audit-slot audit-slot-null">Recorded null</span>
        : <span className="audit-slot audit-slot-value">{value.displayValue}</span>;
    case 'MASKED':
      return <span className="audit-slot audit-slot-masked">Masked (protected)</span>;
    case 'NOT_APPLICABLE':
      return <span className="audit-slot audit-slot-muted">Not applicable</span>;
    case 'NOT_CAPTURED':
      return <span className="audit-slot audit-slot-missing">Not captured (legacy)</span>;
  }
}

function captureSummary(capture: AuditDetail['capture']) {
  switch (capture) {
    case 'DIFF':
      return {
        label: 'Diff capture',
        note: null,
      };
    case 'SNAPSHOT':
      return {
        label: 'Legacy snapshot',
        note: 'Legacy snapshot capture: values prior to this event were not recorded and are not inferred.',
      };
    case 'METADATA_ONLY':
      return {
        label: 'Metadata-only',
        note: 'Metadata-only legacy event: field changes could not be safely parsed and raw payload contents are withheld.',
      };
  }
}

export function RevisionHistoryPage() {
  const { revisionRef = '' } = useParams();
  const location = useLocation();
  const locationState = (location.state as { backTo?: string; auditFilters?: unknown } | null) ?? null;
  const backTo = locationState?.backTo ?? '/admin/audit';
  const auditFilters = locationState?.auditFilters;

  const [detail, setDetail] = useState<AuditDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const heading = useRef<HTMLHeadingElement>(null);

  useEffect(() => {
    heading.current?.focus();
  }, []);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(null);
    const decodedRef = decodeURIComponent(revisionRef);
    adminClient.getAuditRevision(decodedRef)
      .then((res) => {
        if (active) setDetail(res);
      })
      .catch((err) => {
        if (!active) return;
        setDetail(null);
        if (err instanceof AdminRequestError && err.recovery !== 'none') {
          setError('Revision reference expired or belongs to another session. Return to the audit trail to reopen it.');
        } else {
          setError(err instanceof Error ? err.message : 'Unable to load revision details.');
        }
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => { active = false; };
  }, [revisionRef]);

  return (
    <div className="workspace-stack">
      <div className="workspace-breadcrumb-row">
        <Link className="workspace-back-link" to={backTo} state={auditFilters ? { auditFilters } : undefined}>
          Back to audit trail
        </Link>
      </div>

      <header className="workspace-page-header">
        <p className="workspace-eyebrow">Administration</p>
        <h1 ref={heading} tabIndex={-1} className="workspace-heading">Revision history</h1>
        <p className="workspace-subtitle">Inspect the selected event and its field changes.</p>
      </header>

      {loading && <p role="status">Loading revision details…</p>}
      {error && (
        <section className="workspace-card">
          <p role="alert" className="workspace-error">{error}</p>
        </section>
      )}

      {detail && (() => {
        const captureInfo = captureSummary(detail.capture);
        return (
          <div className="workspace-grid">
            <section className="workspace-card" aria-labelledby="revision-changes-heading">
              <div className="audit-card-head">
                <h2 id="revision-changes-heading">{formatEntityHeading(detail.entityType)} revision</h2>
                <span className="workspace-badge">{captureInfo.label}</span>
              </div>

              {captureInfo.note && (
                <p className="workspace-callout" role="note">{captureInfo.note}</p>
              )}

              {detail.changes.length === 0 ? (
                <p className="workspace-empty">No field-level changes are available for display.</p>
              ) : (
                <div className="audit-table-wrap">
                  <table className="audit-table">
                    <thead>
                      <tr>
                        <th scope="col">FIELD</th>
                        <th scope="col">BEFORE</th>
                        <th scope="col">AFTER</th>
                      </tr>
                    </thead>
                    <tbody>
                      {detail.changes.map((change) => (
                        <tr key={change.field}>
                          <td className="audit-mono">{change.field}</td>
                          <td><FieldSlot value={change.before} /></td>
                          <td><FieldSlot value={change.after} /></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>

            <aside className="workspace-card" aria-labelledby="revision-meta-heading">
              <h2 id="revision-meta-heading" className="workspace-eyebrow">DETAILS</h2>
              <h3>Event metadata</h3>
              <dl className="audit-meta-list">
                <div>
                  <dt>Module</dt>
                  <dd>{detail.module}</dd>
                </div>
                <div>
                  <dt>Entity</dt>
                  <dd>{detail.entityType}</dd>
                </div>
                {detail.entityRef && (
                  <div>
                    <dt>Target reference</dt>
                    <dd className="audit-mono">{detail.entityRef}</dd>
                  </div>
                )}
                <div>
                  <dt>Operation</dt>
                  <dd>{detail.operation}</dd>
                </div>
                <div>
                  <dt>Capture</dt>
                  <dd>{captureInfo.label}</dd>
                </div>
                <div>
                  <dt>Actor</dt>
                  <dd className="audit-mono">{detail.actorRef ?? 'Unavailable'}</dd>
                </div>
                <div>
                  <dt>Time (UTC)</dt>
                  <dd>{formatUtcTimestamp(detail.occurredAt)}</dd>
                </div>
                <div>
                  <dt>Origin</dt>
                  <dd className="audit-mono">{detail.maskedIp ? `IP · ${detail.maskedIp}` : 'IP · Unavailable'}</dd>
                </div>
              </dl>
            </aside>
          </div>
        );
      })()}
    </div>
  );
}
