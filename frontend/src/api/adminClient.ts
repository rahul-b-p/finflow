import { createSessionClient } from './apiClient';
import type { components, operations, paths } from './generated/admin';

type Schemas = components['schemas'];
type Query<Operation extends keyof operations> = operations[Operation]['parameters']['query'];
type Recovery = 'none' | 'clear' | 'clear-and-reload';

const messages = {
  invalid: 'The Admin request is invalid.',
  session: 'The Admin request could not be completed with the current session.',
  forbidden: 'You do not have permission for this Admin operation.',
  notFound: 'The requested Admin resource is no longer available.',
  conflict: 'The change conflicts with the current state.',
  staleReference: 'The Admin reference is no longer usable.',
  unavailable: 'The Admin service is temporarily unavailable.',
  unknown: 'The Admin request could not be completed.',
} as const;

type ErrorKind = keyof typeof messages;

export class AdminRequestError extends Error {
  constructor(
    readonly kind: ErrorKind,
    readonly status: number | undefined,
    readonly recovery: Recovery,
  ) {
    super(messages[kind]);
    this.name = 'AdminRequestError';
  }
}

// The RBAC policy shares Auth's one-shot 401 recovery, but never rewrites a
// protected target on 449 or replays a POST/PUT after refresh.
const transport = createSessionClient<paths>('/api/v1/admin', 'rbac');
const requestPolicy = { redirect: 'error' } as const;
const mutation = { write: true } as const;
const target = { reference: true } as const;
const targetMutation = { ...target, ...mutation } as const;

type RequestContext = { write?: boolean; reference?: boolean; cursor?: boolean };

function classify(status: number | undefined, { write, reference, cursor }: RequestContext): AdminRequestError {
  const reload = 'clear-and-reload';
  switch (status) {
    case 400: return new AdminRequestError('invalid', status, cursor ? reload : 'none');
    case 401: return new AdminRequestError('session', status, write ? reload : 'clear');
    case 403: return new AdminRequestError('forbidden', status, 'none');
    case 404: return new AdminRequestError('notFound', status, reference ? reload : 'none');
    case 409: return new AdminRequestError('conflict', status, write ? reload : 'none');
    case 449: return new AdminRequestError('staleReference', status, reload);
    default: {
      const unavailable = status === 408 || (status !== undefined && status >= 500);
      const ambiguous = status === undefined || unavailable;
      return new AdminRequestError(unavailable ? 'unavailable' : 'unknown', status,
        write && ambiguous ? reload : 'none');
    }
  }
}

type TransportCall<T> = () => Promise<{ data?: T; response: Response }>;

function send<T extends object>(call: TransportCall<T>, context?: RequestContext): Promise<T>;
function send(call: TransportCall<unknown>, context: RequestContext, expectedStatus: 204): Promise<void>;
async function send<T>(call: TransportCall<T>, context: RequestContext = {}, expectedStatus = 200) {
  let result: Awaited<ReturnType<TransportCall<T>>>;
  try {
    result = await call();
  } catch (error) {
    // Fetch and JSON parse errors can contain URLs or response content.
    throw error instanceof AdminRequestError ? error : classify(undefined, context);
  }
  if (!result.response.ok) throw classify(result.response.status, context);
  if (result.response.status !== expectedStatus) throw classify(undefined, context);
  if (expectedStatus === 204) return;
  if (result.data === null || typeof result.data !== 'object') throw classify(undefined, context);
  return result.data;
}

function pathReference(value: string) {
  // URL normalization would otherwise remove or replace the target segment.
  if (!value || value === '.' || value === '..') throw classify(400, {});
  return value;
}

export const adminClient = {
  getOperationsOverview: () => send(() => transport.GET('/overview', requestPolicy)),
  listPendingRegistrations: (query?: Query<'listPendingRegistrations'>) => send(
    () => transport.GET('/registrations', { ...requestPolicy, params: { query } }),
    { cursor: query?.cursor !== undefined },
  ),
  getRegistration: (registrationRef: string) => send(() => transport.GET('/registrations/{registrationRef}', {
    ...requestPolicy, params: { path: { registrationRef: pathReference(registrationRef) } },
  }), target),
  decideRegistration: (registrationRef: string, body: Schemas['RegistrationChoice']) => send(
    () => transport.PUT('/registrations/{registrationRef}/decision', {
      ...requestPolicy, params: { path: { registrationRef: pathReference(registrationRef) } }, body,
    }), targetMutation,
  ),
  searchManagedAccounts: (body: Schemas['DirectorySearch']) => send(
    () => transport.POST('/accounts/search', { ...requestPolicy, body }), { cursor: body.cursor !== undefined },
  ),
  getManagedAccount: (accountRef: string) => send(() => transport.GET('/accounts/{accountRef}', {
    ...requestPolicy, params: { path: { accountRef: pathReference(accountRef) } },
  }), target),
  suspendManagedAccount: (accountRef: string, body: Schemas['ExpectedRevision']) => send(
    () => transport.POST('/accounts/{accountRef}/suspend', {
      ...requestPolicy, params: { path: { accountRef: pathReference(accountRef) } }, body,
    }), targetMutation,
  ),
  reinstateManagedAccount: (accountRef: string, body: Schemas['ExpectedRevision']) => send(
    () => transport.POST('/accounts/{accountRef}/reinstate', {
      ...requestPolicy, params: { path: { accountRef: pathReference(accountRef) } }, body,
    }), targetMutation,
  ),
  confirmManagedAccountDeletion: (accountRef: string, body: Schemas['DeletionConfirmation']) => send(
    () => transport.POST('/accounts/{accountRef}/deletion', {
      ...requestPolicy, params: { path: { accountRef: pathReference(accountRef) } }, body,
    }), targetMutation, 204,
  ),
  listAuditSources: () => send(() => transport.GET('/audit/sources', requestPolicy)),
  listAuditRevisions: (query?: Query<'listAuditRevisions'>) => send(
    () => transport.GET('/audit/revisions', { ...requestPolicy, params: { query } }),
    { cursor: query?.cursor !== undefined },
  ),
  getAuditRevision: (revisionRef: string) => send(() => transport.GET('/audit/revisions/{revisionRef}', {
    ...requestPolicy, params: { path: { revisionRef: pathReference(revisionRef) } },
  }), target),
  getAuthenticationPolicy: () => send(() => transport.GET('/configuration/authentication', requestPolicy)),
  saveAuthenticationPolicy: (body: Schemas['SavePolicy']) => send(
    () => transport.PUT('/configuration/authentication', { ...requestPolicy, body }), mutation,
  ),
};

/** Clear the view's unusable cursor, selection, or confirmation before reloading from its source.
 * Use an unwrapped read for reload, not the failed operation. The original failure stays visible.
 */
export async function withAdminRecovery<T>(request: () => Promise<T>, actions: {
  clear: () => void;
  reload: () => Promise<unknown>;
}): Promise<T> {
  try {
    return await request();
  } catch (error) {
    if (error instanceof AdminRequestError && error.recovery !== 'none') {
      try {
        actions.clear();
        if (error.recovery === 'clear-and-reload') await actions.reload();
      } catch {
        // Do not replace the original safe error with a failure from the recovery callbacks.
      }
    }
    throw error;
  }
}
