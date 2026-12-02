/** Hosts (S14) over the typed client. */
import {
  hostCreatedSchema,
  hostListSchema,
  hostSummarySchema,
  type HostCreateBody,
  type HostPatchBody,
} from '@centinela/shared';
import { apiRequest } from '../../api/client';

const enc = encodeURIComponent;

export const hostsApi = {
  list: (signal?: AbortSignal) => apiRequest('/hosts', hostListSchema, { signal }),
  update: (name: string, body: HostPatchBody) =>
    apiRequest(`/hosts/${enc(name)}`, hostSummarySchema, { method: 'PATCH', json: body }),
  create: (body: HostCreateBody) =>
    apiRequest('/hosts', hostCreatedSchema, { method: 'POST', json: body }),
};
