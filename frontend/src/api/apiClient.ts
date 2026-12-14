import createClient from 'openapi-fetch';
import type { paths } from './generated/auth';

export const apiClient = createClient<paths>({
  baseUrl: window.location.origin,
  cache: 'no-store',
  credentials: 'same-origin',
  fetch: (request) => fetch(request),
});
