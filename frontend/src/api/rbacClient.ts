import { createSessionClient } from './apiClient';
import type { paths } from './generated/rbac';

export const rbacClient = createSessionClient<paths>('/api/v1/rbac', 'rbac');

/** Refetch the source list after discarding a stale target, not the original operation. */
export async function refetchOnStaleRbacReference(
  response: Response,
  refetchSource: () => Promise<unknown>,
): Promise<void> {
  if (response.status === 449) {
    await refetchSource();
  }
}
