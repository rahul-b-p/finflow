import { useEffect, useRef, useState } from 'react';
import type { components } from '../../api/generated/rbac';
import { rbacClient } from '../../api/rbacClient';
import { useEffectiveAccess } from '../../context/EffectiveAccessContext';

export type MemberFeature = components['schemas']['MemberFeature'];
type Status = MemberFeature['accessStatus'] | components['schemas']['RequestStatus'];
const labels: Record<Status, string> = {
  AVAILABLE: 'Available', REQUESTED: 'Requested', GRANTED: 'Granted', REJECTED: 'Rejected', APPROVED: 'Approved',
};

export function AccessBadge({ status }: { status: Status }) {
  return <span className={`rbac-badge rbac-badge--${status.toLowerCase()}`}>{labels[status]}</span>;
}

export function canRequestFeature(feature: MemberFeature) {
  return feature.canRequest && (feature.accessStatus === 'AVAILABLE' || feature.accessStatus === 'REJECTED');
}

export function MemberAccessIntro({ title, description }: { title: string; description: string }) {
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => { heading.current?.focus(); }, []);
  return <div className="workspace-intro">
    <p className="workspace-eyebrow">Personal finance</p>
    <h1 ref={heading} tabIndex={-1}>{title}</h1>
    <p>{description}</p>
  </div>;
}

type ReadState<T> = { kind: 'loading' } | { kind: 'denied' } | { kind: 'unavailable' } | { kind: 'ready'; data: T };
type Read<T> = (signal: AbortSignal) => Promise<{ data?: T; response: Response }>;

export function useMemberAccessRead<T>(read: Read<T>) {
  const { revalidateAfterResponse } = useEffectiveAccess();
  const [version, setVersion] = useState(0);
  const [result, setResult] = useState<{ read: Read<T>; version: number; state: ReadState<T> }>();

  useEffect(() => {
    const controller = new AbortController();
    function update(state: ReadState<T>) {
      if (!controller.signal.aborted) setResult({ read, version, state });
    }
    void read(controller.signal).then(({ data, response }) => {
      if (controller.signal.aborted) return;
      if (response.ok && data !== undefined) update({ kind: 'ready', data });
      else {
        update({ kind: response.status === 403 ? 'denied' : 'unavailable' });
        void revalidateAfterResponse(response);
      }
    }).catch(() => update({ kind: 'unavailable' }));
    return () => controller.abort();
  }, [read, version, revalidateAfterResponse]);

  const state: ReadState<T> = result?.read === read && result.version === version ? result.state : { kind: 'loading' };
  return { state, reload: () => setVersion((value) => value + 1) };
}

export function readFeatures(signal: AbortSignal) {
  return rbacClient.GET('/me/features', { signal });
}

export function AccessReadFeedback({ kind, label }: { kind: Exclude<ReadState<unknown>['kind'], 'ready'>; label: string }) {
  if (kind === 'loading') return <p role="status">Loading {label.toLowerCase()}…</p>;
  return <p role="alert" className="workspace-error">
    {kind === 'denied' ? `Access denied. You don’t have permission to view ${label.toLowerCase()}.` : `${label} is unavailable. Try refreshing.`}
  </p>;
}
